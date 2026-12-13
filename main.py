import os

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

import json
import uuid
import hmac
import hashlib
import secrets
from abc import ABC, abstractmethod
from datetime import datetime, date, timedelta, timezone
from functools import wraps

import jwt
from fastapi import FastAPI, Request, HTTPException, Depends
from fastapi.security import HTTPBearer
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from pymongo import MongoClient
from pymongo.errors import PyMongoError, DuplicateKeyError, OperationFailure


needed_settings = ["SECRET_KEY", "MONGO_URL", "FRONTEND_URL", "SUPERADMIN_EMAIL"]
missing_settings = [name for name in needed_settings if not os.getenv(name)]
if missing_settings:
    raise RuntimeError("Please set these environment variables first: " + ", ".join(missing_settings))

SECRET_KEY = os.getenv("SECRET_KEY")
MONGO_URL = os.getenv("MONGO_URL")
FRONTEND_URL = os.getenv("FRONTEND_URL")
OWNER_EMAIL = os.getenv("SUPERADMIN_EMAIL").strip().lower()
DB_NAME = os.getenv("DB_NAME", "shelfspace")
TOKEN_HOURS = int(os.getenv("TOKEN_HOURS", "12"))
STUDENT_VERIFY_DAYS = int(os.getenv("STUDENT_VERIFY_DAYS", "365"))
MAX_MONEY = 10000000

if os.getenv("VERCEL"):
    EXPORT_FOLDER = os.getenv("EXPORT_FOLDER", "/tmp/exports")
else:
    EXPORT_FOLDER = os.getenv("EXPORT_FOLDER", "exports")

ALL_COLLECTIONS = [
    "users", "libraries", "librarian_applications", "books", "book_copies",
    "memberships", "loans", "reservations", "renewals", "dues", "payments",
    "refunds", "notifications", "activity_logs", "blocked_tokens",
]

EXPORT_COLLECTIONS = [name for name in ALL_COLLECTIONS if name != "blocked_tokens"]

DEFAULT_POLICY = {
    "member_fee": 0,
    "student_fee": 0,
    "membership_days": 365,
    "reservation_fee": 0,
    "borrowing_fee_per_day": 0,
    "borrow_days": 14,
    "max_books": 3,
    "max_renewals": 1,
    "renewal_days": 7,
    "daily_fine": 0,
    "fixed_late_charge": 0,
    "fine_cap": 0,
    "replacement_charge": 0,
    "hold_hours": 48,
    "grace_days": 30,
    "block_if_dues": False,
    "refund_days": 7,
}

LOAN_POLICY_KEYS = [
    "borrow_days", "borrowing_fee_per_day", "daily_fine", "fixed_late_charge",
    "fine_cap", "replacement_charge", "max_renewals", "renewal_days",
]

LIBRARY_STATUSES = ["Active", "Suspended", "Inactive"]
COPY_STATUSES = ["Available", "Reserved", "Held for Reservation", "Borrowed", "Damaged", "Lost"]
COPY_CONDITIONS = ["New", "Good", "Fair", "Damaged"]
ACTIVE_RESERVATION = ["Pending Payment", "Confirmed", "Ready for Collection"]
OPEN_MEMBERSHIP = ["Requested", "Approved", "Pending Payment", "Active", "Suspended"]

app = FastAPI(
    title="ShelfSpace",
    dependencies=[Depends(HTTPBearer(auto_error=False))]
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[FRONTEND_URL],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

client = MongoClient(MONGO_URL, serverSelectionTimeoutMS=5000)


def pick_database_name(wanted):
    try:
        for existing in client.list_database_names():
            if existing.lower() == wanted.lower():
                return existing
    except PyMongoError:
        pass
    return wanted


db = client[pick_database_name(DB_NAME)]


def now_utc():
    return datetime.now(timezone.utc)


def now_text():
    return now_utc().isoformat(timespec="microseconds")


def today_utc():
    return now_utc().date()


def today_text():
    return today_utc().isoformat()


def new_id(prefix):
    return prefix + uuid.uuid4().hex[:10]


def one(name, query, session=None):
    return db[name].find_one(query, {"_id": 0}, session=session)


def many(name, query=None, session=None):
    return list(db[name].find(query or {}, {"_id": 0}, session=session))


def count(name, query, session=None):
    return db[name].count_documents(query, session=session)


def add(name, record, session=None):
    db[name].insert_one(dict(record), session=session)
    return record


def change(name, query, values, session=None, unset=None):
    update = {"$set": values}
    if unset:
        update["$unset"] = {key: "" for key in unset}
    result = db[name].update_one(query, update, session=session)
    return result.matched_count


def must_find(name, key, value, session=None):
    record = one(name, {key: value}, session)
    if record is None:
        raise HTTPException(404, "Record not found")
    return record


def in_transaction(work):
    with client.start_session() as session:
        return session.with_transaction(work)


def check_database():
    try:
        info = client.admin.command("hello")
    except PyMongoError:
        raise RuntimeError("Cannot connect to MongoDB. Check MONGO_URL and make sure MongoDB is running")
    if "setName" not in info and info.get("msg") != "isdbgrid":
        raise RuntimeError("This MongoDB does not support transactions. Use MongoDB Atlas or a local replica set")


def make_indexes():
    existing = db.list_collection_names()
    for name in ALL_COLLECTIONS:
        if name not in existing:
            try:
                db.create_collection(name)
            except OperationFailure as error:
                if "already exists" not in str(error):
                    raise
    single_unique = [
        ("users", "user_id"), ("users", "email"), ("libraries", "library_id"),
        ("libraries", "code"), ("books", "book_id"), ("book_copies", "copy_id"),
        ("memberships", "membership_id"), ("loans", "loan_id"),
        ("reservations", "reservation_id"), ("dues", "due_id"),
        ("payments", "payment_id"), ("payments", "receipt_no"),
        ("refunds", "refund_id"), ("renewals", "renewal_id"),
        ("librarian_applications", "application_id"),
        ("librarian_applications", "user_id"),
        ("blocked_tokens", "jti"),
    ]
    sparse_unique = [
        ("reservations", "active_key"), ("renewals", "active_key"),
        ("payments", "request_key"),
    ]
    try:
        for name, field in single_unique:
            db[name].create_index(field, unique=True)
        for name, field in sparse_unique:
            db[name].create_index(field, unique=True, sparse=True)
        db["books"].create_index([("library_id", 1), ("isbn", 1)], unique=True)
        db["memberships"].create_index([("user_id", 1), ("library_id", 1)], unique=True)
        db["libraries"].create_index("librarian_id", unique=True, name="one_librarian_per_library",
                                     partialFilterExpression={"librarian_id": {"$gt": ""}})
        db["users"].create_index("library_id", unique=True, name="one_library_per_librarian",
                                 partialFilterExpression={"library_id": {"$gt": ""}})
        db["users"].create_index("role", unique=True, name="only_one_superadmin",
                                 partialFilterExpression={"role": "superadmin"})
        db["blocked_tokens"].create_index("expires_at", expireAfterSeconds=0)
    except DuplicateKeyError:
        raise RuntimeError("Old duplicate data stops the unique rules. Clean the database and start again")


def save_json_file(name, data):
    try:
        if not os.path.exists(EXPORT_FOLDER):
            os.makedirs(EXPORT_FOLDER)
        stamp = now_utc().strftime("%Y%m%d_%H%M%S")
        path = os.path.join(EXPORT_FOLDER, name + "_" + stamp + ".json")
        with open(path, "w") as file:
            json.dump(data, file, indent=2)
        return path
    except OSError:
        raise HTTPException(500, "Could not write the export file")


def check_email_format(email):
    if " " in email or email.count("@") != 1:
        raise ValueError("Email is not valid")
    if "." not in email.split("@")[1]:
        raise ValueError("Email is not valid")


def check_password(password):
    if len(password) < 8 or len(password) > 100:
        raise ValueError("Password must be 8 to 100 characters")


def clean_policy(new_values, old_policy):
    policy = dict(old_policy)
    for key, value in new_values.items():
        if key not in DEFAULT_POLICY:
            raise ValueError("Unknown policy name: " + key)
        if isinstance(DEFAULT_POLICY[key], bool):
            if not isinstance(value, bool):
                raise ValueError(key + " must be true or false")
        else:
            if isinstance(value, bool) or not isinstance(value, int) or value < 0 or value > MAX_MONEY:
                raise ValueError(key + " must be a whole number from 0 to " + str(MAX_MONEY))
        policy[key] = value
    if policy["borrow_days"] < 1:
        raise ValueError("borrow_days must be at least 1")
    return policy


def hash_password(password):
    salt = secrets.token_hex(8)
    hashed = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 100000).hex()
    return salt + "$" + hashed


def check_password_hash(password, stored):
    salt, hashed = stored.split("$")
    test = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 100000).hex()
    return hmac.compare_digest(test, hashed)


def create_token(user_id):
    payload = {
        "user_id": user_id,
        "jti": uuid.uuid4().hex,
        "exp": now_utc() + timedelta(hours=TOKEN_HOURS),
    }
    return jwt.encode(payload, SECRET_KEY, algorithm="HS256")


def read_token(token):
    try:
        return jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
    except jwt.PyJWTError:
        return None


def get_current_user(request):
    header = request.headers.get("Authorization", "")
    if not header.startswith("Bearer "):
        raise HTTPException(401, "Please login first")
    payload = read_token(header[7:])
    if payload is None:
        raise HTTPException(401, "Your login is invalid or expired")
    if one("blocked_tokens", {"jti": payload["jti"]}) is not None:
        raise HTTPException(401, "Please login again")
    user_data = one("users", {"user_id": payload["user_id"]})
    if user_data is None:
        raise HTTPException(401, "User not found")
    if user_data["role"] == "superadmin" and user_data["email"] != OWNER_EMAIL:
        raise HTTPException(403, "This account is not the owner account")
    request.state.payload = payload
    return make_user(user_data)


def login_required(func):
    @wraps(func)
    def wrapper(*args, **kwargs):
        request = kwargs["request"]
        request.state.user = get_current_user(request)
        return func(*args, **kwargs)
    return wrapper


def role_required(*roles):
    def decorator(func):
        @wraps(func)
        def wrapper(*args, **kwargs):
            request = kwargs["request"]
            user = get_current_user(request)
            if user.role not in roles:
                raise HTTPException(403, "You are not allowed to do this")
            request.state.user = user
            return func(*args, **kwargs)
        return wrapper
    return decorator


def log_activity(action):
    def decorator(func):
        @wraps(func)
        def wrapper(*args, **kwargs):
            result = func(*args, **kwargs)
            user = kwargs["request"].state.user
            library_id = ""
            description = ""
            if isinstance(result, dict):
                library_id = result.get("library_id", "")
                description = result.get("message", "")
            system.add_log(user, action, library_id, description)
            return result
        return wrapper
    return decorator


class Person(ABC):
    @abstractmethod
    def get_dashboard_type(self):
        pass

    @abstractmethod
    def check_email(self, email):
        pass


class User(Person):
    def __init__(self, user_id, name, email, password, role, created_on):
        self._user_id = user_id
        self._role = role
        self._created_on = created_on
        self._password = password
        self.name = name
        self.email = email

    @property
    def user_id(self):
        return self._user_id

    @property
    def role(self):
        return self._role

    @property
    def created_on(self):
        return self._created_on

    @property
    def name(self):
        return self._name

    @name.setter
    def name(self, value):
        value = value.strip()
        if value == "" or len(value) > 100:
            raise ValueError("Name must be 1 to 100 characters")
        self._name = value

    @property
    def email(self):
        return self._email

    @email.setter
    def email(self, value):
        value = value.strip().lower()
        check_email_format(value)
        self.check_email(value)
        self._email = value

    @property
    def password(self):
        return self._password

    def set_new_password(self, plain_password):
        check_password(plain_password)
        self._password = hash_password(plain_password)

    def password_matches(self, plain_password):
        return check_password_hash(plain_password, self._password)

    def can_access_library(self, library_id):
        return False

    def to_dict(self):
        return {key.lstrip("_"): value for key, value in vars(self).items()}

    def public_info(self):
        info = self.to_dict()
        info.pop("password")
        return info


class SuperAdmin(User):
    def __init__(self, user_id, name, email, password, created_on):
        super().__init__(user_id, name, email, password, "superadmin", created_on)

    def check_email(self, email):
        pass

    def get_dashboard_type(self):
        return "superadmin_dashboard"

    def can_access_library(self, library_id):
        return True


class Librarian(User):
    def __init__(self, user_id, name, email, password, created_on, library_id=""):
        super().__init__(user_id, name, email, password, "librarian", created_on)
        self._library_id = library_id

    @property
    def library_id(self):
        return self._library_id

    def check_email(self, email):
        pass

    def get_dashboard_type(self):
        if self._library_id == "":
            return "librarian_application_status"
        return "librarian_dashboard"

    def can_access_library(self, library_id):
        return self._library_id != "" and self._library_id == library_id


class Member(User):
    def __init__(self, user_id, name, email, password, created_on, role="member"):
        super().__init__(user_id, name, email, password, role, created_on)

    def check_email(self, email):
        if not email.endswith("@gmail.com"):
            raise ValueError("Members must use a Gmail address (@gmail.com)")

    def get_dashboard_type(self):
        return "member_dashboard"


class Student(Member):
    def __init__(self, user_id, name, email, password, created_on, verified_on=""):
        super().__init__(user_id, name, email, password, created_on, "student")
        self._verified_on = verified_on

    @property
    def verified_on(self):
        return self._verified_on

    def mark_verified(self):
        self._verified_on = today_text()

    def check_email(self, email):
        if not email.endswith(".edu.pk"):
            raise ValueError("Students must use an email ending with .edu.pk")

    def get_dashboard_type(self):
        return "student_dashboard"

    def valid_until(self):
        if self._verified_on == "":
            return ""
        last_day = date.fromisoformat(self._verified_on) + timedelta(days=STUDENT_VERIFY_DAYS)
        return last_day.isoformat()

    def benefits_active(self, grace_days):
        until = self.valid_until()
        if until == "":
            return False
        last_day = date.fromisoformat(until) + timedelta(days=int(grace_days))
        return today_utc() <= last_day


def make_user(data):
    role = data["role"]
    if role == "superadmin":
        return SuperAdmin(data["user_id"], data["name"], data["email"], data["password"], data["created_on"])
    if role == "librarian":
        return Librarian(data["user_id"], data["name"], data["email"], data["password"],
                         data["created_on"], data.get("library_id", ""))
    if role == "student":
        return Student(data["user_id"], data["name"], data["email"], data["password"],
                       data["created_on"], data.get("verified_on", ""))
    return Member(data["user_id"], data["name"], data["email"], data["password"], data["created_on"])


class Record:
    def to_dict(self):
        return {key.lstrip("_"): value for key, value in vars(self).items()}


class Library(Record):
    def __init__(self, library_id, code, name, location, description, status,
                 created_on, librarian_id, policy, librarian_history):
        self.library_id = library_id
        self.code = code
        self.name = name
        self.location = location
        self.description = description
        self.status = status
        self.created_on = created_on
        self.librarian_id = librarian_id
        self.policy = policy
        self.librarian_history = librarian_history

    @property
    def status(self):
        return self._status

    @status.setter
    def status(self, value):
        if value not in LIBRARY_STATUSES:
            raise ValueError("Status must be Active, Suspended or Inactive")
        self._status = value

    def assign_librarian(self, new_librarian_id):
        self.librarian_history.append({
            "old_librarian_id": self.librarian_id,
            "new_librarian_id": new_librarian_id,
            "changed_on": now_text(),
        })
        self.librarian_id = new_librarian_id


class Book(Record):
    def __init__(self, book_id, library_id, title, author, isbn, category,
                 publisher, description, added_on):
        self.book_id = book_id
        self.library_id = library_id
        self.title = title
        self.author = author
        self.isbn = isbn
        self.category = category
        self.publisher = publisher
        self.description = description
        self.added_on = added_on


class BookCopy(Record):
    def __init__(self, copy_id, book_id, library_id, status, condition, added_on):
        self.copy_id = copy_id
        self.book_id = book_id
        self.library_id = library_id
        self.status = status
        self.condition = condition
        self.added_on = added_on

    @property
    def status(self):
        return self._status

    @status.setter
    def status(self, value):
        if value not in COPY_STATUSES:
            raise ValueError("Invalid copy status: " + str(value))
        self._status = value


class Membership(Record):
    def __init__(self, membership_id, user_id, library_id, status, requested_on,
                 fee, start_date, expiry_date, note):
        self.membership_id = membership_id
        self.user_id = user_id
        self.library_id = library_id
        self.status = status
        self.requested_on = requested_on
        self.fee = fee
        self.start_date = start_date
        self.expiry_date = expiry_date
        self.note = note


class Due(Record):
    def __init__(self, due_id, user_id, library_id, category, amount, original_amount,
                 paid, refunded, status, reference_id, created_on):
        self.due_id = due_id
        self.user_id = user_id
        self.library_id = library_id
        self.category = category
        self.amount = amount
        self.original_amount = original_amount
        self.paid = paid
        self.refunded = refunded
        self.status = status
        self.reference_id = reference_id
        self.created_on = created_on


class Loan(Record):
    def __init__(self, loan_id, user_id, library_id, copy_id, book_id, issue_date,
                 due_date, return_date, status, renewals_used, policy, renewal_history):
        self.loan_id = loan_id
        self.user_id = user_id
        self.library_id = library_id
        self.copy_id = copy_id
        self.book_id = book_id
        self.issue_date = issue_date
        self.due_date = due_date
        self.return_date = return_date
        self.status = status
        self.renewals_used = renewals_used
        self.policy = policy
        self.renewal_history = renewal_history

    def overdue_days(self, on_date):
        days = (on_date - date.fromisoformat(self.due_date)).days
        if days < 0:
            return 0
        return days

    def late_charges(self, on_date):
        days = self.overdue_days(on_date)
        if days == 0:
            return 0, 0, 0
        daily_part = days * self.policy["daily_fine"]
        fixed_part = self.policy["fixed_late_charge"]
        cap = self.policy["fine_cap"]
        if cap > 0:
            daily_part = min(daily_part, cap)
            fixed_part = min(fixed_part, cap - daily_part)
        return days, daily_part, fixed_part

    def borrowing_fee(self, on_date):
        days_kept = (on_date - date.fromisoformat(self.issue_date)).days
        if days_kept < 1:
            days_kept = 1
        return days_kept * self.policy["borrowing_fee_per_day"]


class Reservation(Record):
    def __init__(self, reservation_id, user_id, library_id, book_id, status,
                 created_on, due_id, copy_id, hold_until, active_key):
        self.reservation_id = reservation_id
        self.user_id = user_id
        self.library_id = library_id
        self.book_id = book_id
        self.status = status
        self.created_on = created_on
        self.due_id = due_id
        self.copy_id = copy_id
        self.hold_until = hold_until
        self.active_key = active_key


class Payment(Record):
    def __init__(self, payment_id, receipt_no, user_id, library_id, amount,
                 paid_on, confirmed_by, applied_to):
        self.payment_id = payment_id
        self.receipt_no = receipt_no
        self.user_id = user_id
        self.library_id = library_id
        self._amount = amount
        self.paid_on = paid_on
        self.confirmed_by = confirmed_by
        self.applied_to = applied_to

    @property
    def amount(self):
        return self._amount


class Refund(Record):
    def __init__(self, refund_id, payment_id, user_id, library_id, amount,
                 reason, refunded_by, refunded_on, reversed_dues):
        self.refund_id = refund_id
        self.payment_id = payment_id
        self.user_id = user_id
        self.library_id = library_id
        self.amount = amount
        self.reason = reason
        self.refunded_by = refunded_by
        self.refunded_on = refunded_on
        self.reversed_dues = reversed_dues


class Notification(Record):
    def __init__(self, notification_id, user_id, library_id, message, created_on, is_read):
        self.notification_id = notification_id
        self.user_id = user_id
        self.library_id = library_id
        self.message = message
        self.created_on = created_on
        self.is_read = is_read


class ActivityLog(Record):
    def __init__(self, log_id, user_id, role, action, library_id, created_on, description):
        self.log_id = log_id
        self.user_id = user_id
        self.role = role
        self.action = action
        self.library_id = library_id
        self.created_on = created_on
        self.description = description


def public_library(library):
    keys = ["library_id", "code", "name", "location", "description", "status", "policy"]
    return {key: library[key] for key in keys}


class ShelfSpace:
    def get_library(self, library_id, session=None):
        library = one("libraries", {"library_id": library_id}, session)
        if library is None:
            raise HTTPException(404, "Library not found")
        return library

    def my_library(self, user, write=False, session=None):
        if user.library_id == "":
            raise HTTPException(403, "No library is assigned to you")
        library = self.get_library(user.library_id, session)
        if library["librarian_id"] != user.user_id:
            raise HTTPException(403, "You are not the librarian of this library")
        if write and library["status"] != "Active":
            raise HTTPException(403, "This library is not active right now")
        return library

    def add_log(self, user, action, library_id="", description=""):
        log = ActivityLog(new_id("LOG"), user.user_id, user.role, action,
                          library_id, now_text(), description)
        try:
            add("activity_logs", log.to_dict())
        except PyMongoError:
            print("Could not save the activity log")

    def notify(self, user_id, message, library_id="", session=None):
        if user_id == "":
            return
        note = Notification(new_id("NTF"), user_id, library_id, message, now_text(), False)
        add("notifications", note.to_dict(), session)

    def create_due(self, user_id, library_id, category, amount, reference_id, session):
        if amount <= 0:
            return None
        due = Due(new_id("DUE"), user_id, library_id, category, amount, amount,
                  0, 0, "Pending", reference_id, now_text())
        add("dues", due.to_dict(), session)
        return due.to_dict()

    def outstanding_total(self, user_id, library_id, session=None):
        total = 0
        for due in many("dues", {"user_id": user_id, "library_id": library_id, "status": "Pending"}, session):
            total += due["amount"] - due["paid"]
        return total

    def membership_fee_for(self, user_data, policy):
        if user_data["role"] == "student":
            student = make_user(user_data)
            if student.benefits_active(policy["grace_days"]):
                return min(policy["member_fee"], policy["student_fee"])
        return policy["member_fee"]

    def activation_values(self, policy):
        expiry = ""
        if policy["membership_days"] > 0:
            expiry = (today_utc() + timedelta(days=policy["membership_days"])).isoformat()
        return {"status": "Active", "start_date": today_text(), "expiry_date": expiry}

    def get_active_membership(self, user_id, library_id, session=None):
        membership = one("memberships", {"user_id": user_id, "library_id": library_id, "status": "Active"}, session)
        if membership is None:
            return None
        expiry = membership["expiry_date"]
        if expiry != "" and expiry < today_text():
            change("memberships", {"membership_id": membership["membership_id"]}, {"status": "Expired"}, session)
            self.notify(user_id, "Your membership has expired", library_id, session)
            return None
        return membership

    def close_reservation(self, reservation_id, status, session=None):
        change("reservations", {"reservation_id": reservation_id}, {"status": status}, session,
               unset=["active_key"])

    def after_due_paid(self, due, session):
        library = self.get_library(due["library_id"], session)
        if due["category"] == "Membership fee":
            matched = change("memberships",
                             {"membership_id": due["reference_id"], "status": "Pending Payment"},
                             self.activation_values(library["policy"]), session)
            if matched == 1:
                self.notify(due["user_id"], "Your membership is now active", due["library_id"], session)
        if due["category"] == "Reservation fee":
            matched = change("reservations",
                             {"reservation_id": due["reference_id"], "status": "Pending Payment"},
                             {"status": "Confirmed"}, session)
            if matched == 1:
                reservation = one("reservations", {"reservation_id": due["reference_id"]}, session)
                self.notify(due["user_id"], "Your reservation is confirmed", due["library_id"], session)
                self.give_copies_to_queue(reservation["library_id"], reservation["book_id"], session)

    def apply_payment(self, user_id, library_id, amount, librarian, request_id, session):
        request_key = ""
        if request_id != "":
            request_key = librarian.user_id + "|" + request_id
            old = one("payments", {"request_key": request_key}, session)
            if old is not None:
                old.pop("request_key", None)
                return old

        dues = many("dues", {"user_id": user_id, "library_id": library_id, "status": "Pending"}, session)
        dues.sort(key=lambda d: d["created_on"])
        total_due = 0
        for due in dues:
            total_due += due["amount"] - due["paid"]
        if total_due <= 0:
            raise HTTPException(400, "This user has no outstanding dues in this library")
        if amount > total_due:
            raise HTTPException(400, "Amount is more than the outstanding dues")

        left = amount
        applied = []
        finished = []
        for due in dues:
            if left <= 0:
                break
            part = min(left, due["amount"] - due["paid"])
            new_paid = due["paid"] + part
            values = {"paid": new_paid}
            if new_paid >= due["amount"]:
                values["status"] = "Paid"
            matched = change("dues", {"due_id": due["due_id"], "paid": due["paid"], "status": "Pending"},
                             values, session)
            if matched == 0:
                raise HTTPException(409, "Dues changed while paying. Please try again")
            left -= part
            applied.append({"due_id": due["due_id"], "category": due["category"], "amount": part})
            if new_paid >= due["amount"]:
                finished.append(due)

        payment = Payment(new_id("PAY"), "RCP-" + uuid.uuid4().hex[:8].upper(), user_id,
                          library_id, amount, now_text(), librarian.user_id, applied)
        record = payment.to_dict()
        if request_key != "":
            record["request_key"] = request_key
        add("payments", record, session)
        for due in finished:
            self.after_due_paid(due, session)
        self.notify(user_id, "Payment of " + str(amount) + " received. Receipt " + payment.receipt_no,
                    library_id, session)
        return payment.to_dict()

    def make_refund(self, payment_id, amount, reason, librarian, library, session):
        payment = one("payments", {"payment_id": payment_id}, session)
        if payment is None or payment["library_id"] != library["library_id"]:
            raise HTTPException(404, "Payment not found")
        paid_on = date.fromisoformat(payment["paid_on"][:10])
        if (today_utc() - paid_on).days > library["policy"]["refund_days"]:
            raise HTTPException(400, "The refund period for this payment is over")

        old_refunds = many("refunds", {"payment_id": payment_id}, session)
        already = 0
        for old in old_refunds:
            already += old["amount"]
        if amount > payment["amount"] - already:
            raise HTTPException(400, "Refund is more than the remaining payment amount")

        left = amount
        reversed_dues = []
        for item in reversed(payment["applied_to"]):
            taken = 0
            for old in old_refunds:
                for part in old["reversed_dues"]:
                    if part["due_id"] == item["due_id"]:
                        taken += part["amount"]
            part_amount = min(left, item["amount"] - taken)
            if part_amount > 0:
                reversed_dues.append({"due_id": item["due_id"], "category": item["category"],
                                      "amount": part_amount})
                left -= part_amount
            if left <= 0:
                break
        if left > 0:
            raise HTTPException(400, "This refund cannot be matched with the payment")

        for item in reversed_dues:
            due = one("dues", {"due_id": item["due_id"]}, session)
            values = {"paid": due["paid"] - item["amount"], "refunded": due["refunded"] + item["amount"]}
            if due["status"] == "Paid":
                values["amount"] = due["amount"] - item["amount"]
                if values["amount"] == 0:
                    values["status"] = "Refunded"
            matched = change("dues", {"due_id": due["due_id"], "paid": due["paid"],
                                      "refunded": due["refunded"]}, values, session)
            if matched == 0:
                raise HTTPException(409, "Dues changed while refunding. Please try again")
            if values.get("status") == "Refunded":
                self.cancel_for_refunded_due(due, session)

        refund = Refund(new_id("RFD"), payment_id, payment["user_id"], library["library_id"],
                        amount, reason, librarian.user_id, now_text(), reversed_dues)
        add("refunds", refund.to_dict(), session)
        self.notify(payment["user_id"], "A refund of " + str(amount) + " was recorded",
                    library["library_id"], session)
        return refund.to_dict()

    def cancel_for_refunded_due(self, due, session):
        if due["category"] == "Membership fee":
            change("memberships",
                   {"membership_id": due["reference_id"], "status": {"$in": ["Active", "Pending Payment"]}},
                   {"status": "Expired", "note": "Membership fee was refunded"}, session)
        if due["category"] == "Reservation fee":
            reservation = one("reservations", {"reservation_id": due["reference_id"]}, session)
            if reservation is not None and reservation["status"] in ACTIVE_RESERVATION:
                self.close_reservation(reservation["reservation_id"], "Cancelled", session)
                self.free_held_copy(reservation, session)

    def free_held_copy(self, reservation, session):
        if reservation["status"] == "Ready for Collection" and reservation["copy_id"] != "":
            matched = change("book_copies",
                             {"copy_id": reservation["copy_id"], "status": "Held for Reservation"},
                             {"status": "Available"}, session)
            if matched == 1:
                self.give_copies_to_queue(reservation["library_id"], reservation["book_id"], session)

    def give_copies_to_queue(self, library_id, book_id, session):
        library = self.get_library(library_id, session)
        hold_hours = library["policy"]["hold_hours"]
        waiting = many("reservations", {"library_id": library_id, "book_id": book_id,
                                        "status": "Confirmed"}, session)
        waiting.sort(key=lambda r: r["created_on"])
        for reservation in waiting:
            copy = db["book_copies"].find_one_and_update(
                {"library_id": library_id, "book_id": book_id, "status": "Available"},
                {"$set": {"status": "Held for Reservation"}},
                projection={"_id": 0}, session=session)
            if copy is None:
                break
            hold_until = (now_utc() + timedelta(hours=hold_hours)).isoformat(timespec="microseconds")
            matched = change("reservations",
                             {"reservation_id": reservation["reservation_id"], "status": "Confirmed"},
                             {"status": "Ready for Collection", "copy_id": copy["copy_id"],
                              "hold_until": hold_until}, session)
            if matched == 0:
                raise HTTPException(409, "The reservation changed. Please try again")
            self.notify(reservation["user_id"],
                        "Your reserved book is ready. Collect it before " + hold_until, library_id, session)

    def expire_reservations(self, library_id, session):
        library = self.get_library(library_id, session)
        hold_hours = library["policy"]["hold_hours"]
        books_to_check = set()
        for reservation in many("reservations", {"library_id": library_id,
                                                 "status": {"$in": ACTIVE_RESERVATION}}, session):
            if reservation["status"] == "Ready for Collection" and reservation["hold_until"] < now_text():
                self.close_reservation(reservation["reservation_id"], "Expired", session)
                change("book_copies", {"copy_id": reservation["copy_id"], "status": "Held for Reservation"},
                       {"status": "Available"}, session)
                books_to_check.add(reservation["book_id"])
                self.notify(reservation["user_id"], "Your reservation has expired", library_id, session)
            elif reservation["status"] == "Pending Payment":
                created = datetime.fromisoformat(reservation["created_on"])
                if created + timedelta(hours=hold_hours) < now_utc():
                    self.close_reservation(reservation["reservation_id"], "Expired", session)
                    change("dues", {"due_id": reservation["due_id"], "status": "Pending"},
                           {"status": "Cancelled"}, session)
                    self.notify(reservation["user_id"], "Your reservation expired because it was not paid",
                                library_id, session)
        for book_id in books_to_check:
            self.give_copies_to_queue(library_id, book_id, session)

    def refresh_reservations(self, library_id):
        in_transaction(lambda session: self.expire_reservations(library_id, session))

    def renewal_problem(self, loan, session=None):
        if loan["status"] != "Active":
            return "This loan is not active"
        if self.get_active_membership(loan["user_id"], loan["library_id"], session) is None:
            return "Membership is not active"
        if loan["due_date"] < today_text():
            return "Overdue books cannot be renewed"
        if loan["renewals_used"] >= loan["policy"]["max_renewals"]:
            return "Renewal limit reached"
        other = one("reservations", {"library_id": loan["library_id"], "book_id": loan["book_id"],
                                     "status": {"$in": ["Confirmed", "Ready for Collection"]},
                                     "user_id": {"$ne": loan["user_id"]}}, session)
        if other is not None:
            return "Another member has reserved this book"
        return ""

    def book_titles(self):
        return {book["book_id"]: book["title"] for book in many("books")}

    def library_names(self):
        return {library["library_id"]: library["name"] for library in many("libraries")}

    def loan_view(self, loan, titles):
        item = dict(loan)
        item["title"] = titles.get(loan["book_id"], "")
        item["overdue_days"] = 0
        if loan["status"] == "Active":
            item["overdue_days"] = Loan(**loan).overdue_days(today_utc())
        return item

    def total_paid(self, library_id=""):
        query = {"library_id": library_id} if library_id != "" else {}
        total = 0
        for payment in many("payments", query):
            total += payment["amount"]
        return total

    def total_refunded(self, library_id=""):
        query = {"library_id": library_id} if library_id != "" else {}
        total = 0
        for refund in many("refunds", query):
            total += refund["amount"]
        return total

    def total_pending(self, library_id=""):
        query = {"status": "Pending"}
        if library_id != "":
            query["library_id"] = library_id
        total = 0
        for due in many("dues", query):
            total += due["amount"] - due["paid"]
        return total

    def copy_count(self, library_id, status):
        return count("book_copies", {"library_id": library_id, "status": status})

    def library_report(self, library_id):
        today = today_text()
        collected = self.total_paid(library_id)
        refunded = self.total_refunded(library_id)
        return {
            "library_id": library_id,
            "total_books": count("books", {"library_id": library_id}),
            "total_copies": count("book_copies", {"library_id": library_id}),
            "available_copies": self.copy_count(library_id, "Available"),
            "borrowed_copies": self.copy_count(library_id, "Borrowed"),
            "reserved_copies": self.copy_count(library_id, "Held for Reservation")
                               + self.copy_count(library_id, "Reserved"),
            "damaged_copies": self.copy_count(library_id, "Damaged"),
            "lost_copies": self.copy_count(library_id, "Lost"),
            "active_memberships": count("memberships", {"library_id": library_id, "status": "Active"}),
            "pending_applications": count("memberships", {"library_id": library_id, "status": "Requested"}),
            "pending_payments": count("dues", {"library_id": library_id, "status": "Pending"}),
            "pending_amount": self.total_pending(library_id),
            "overdue_loans": count("loans", {"library_id": library_id, "status": "Active",
                                             "due_date": {"$lt": today}}),
            "issued_today": count("loans", {"library_id": library_id, "issue_date": today}),
            "returned_today": count("loans", {"library_id": library_id, "return_date": today}),
            "revenue_collected": collected,
            "refunded": refunded,
            "net_revenue": collected - refunded,
        }


system = ShelfSpace()


def check_superadmin():
    admins = many("users", {"role": "superadmin"})
    if len(admins) > 1:
        raise RuntimeError("More than one SuperAdmin was found in the database. Fix this before starting")
    if len(admins) == 1 and admins[0]["email"] != OWNER_EMAIL:
        raise RuntimeError("The SuperAdmin in the database does not match SUPERADMIN_EMAIL")


def create_superadmin_if_missing():
    if count("users", {"role": "superadmin"}) > 0:
        return
    password = os.getenv("SUPERADMIN_PASSWORD")
    if not password:
        raise RuntimeError("No SuperAdmin exists yet. Set SUPERADMIN_PASSWORD for the first start")
    if one("users", {"email": OWNER_EMAIL}) is not None:
        raise RuntimeError("The owner email is already used by a normal account")
    check_password(password)
    name = os.getenv("SUPERADMIN_NAME", "Owner")
    admin = SuperAdmin(new_id("USR"), name, OWNER_EMAIL, hash_password(password), now_text())
    try:
        add("users", admin.to_dict())
        print("SuperAdmin account created for", OWNER_EMAIL)
    except DuplicateKeyError:
        check_superadmin()


check_database()
check_superadmin()
make_indexes()
create_superadmin_if_missing()


@app.exception_handler(ValueError)
def value_error_handler(request, error):
    return JSONResponse(status_code=400, content={"detail": str(error)})


@app.exception_handler(DuplicateKeyError)
def duplicate_handler(request, error):
    return JSONResponse(status_code=409, content={"detail": "This record already exists. Duplicate request blocked"})


@app.exception_handler(PyMongoError)
def database_error_handler(request, error):
    print("Database error:", error)
    return JSONResponse(status_code=503, content={"detail": "Database problem. Please try again later"})


@app.exception_handler(Exception)
def server_error_handler(request, error):
    print("Server error:", error)
    return JSONResponse(status_code=500, content={"detail": "Something went wrong on the server"})


class RegisterIn(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    email: str = Field(max_length=100)
    password: str = Field(min_length=8, max_length=100)
    account_type: str = Field(max_length=20)
    message: str = Field(default="", max_length=500)


class LoginIn(BaseModel):
    email: str = Field(max_length=100)
    password: str = Field(max_length=100)


class LibraryIn(BaseModel):
    code: str = Field(min_length=1, max_length=20)
    name: str = Field(min_length=1, max_length=100)
    location: str = Field(min_length=1, max_length=100)
    description: str = Field(default="", max_length=500)
    policy: dict = {}


class LibraryUpdateIn(BaseModel):
    name: str = Field(default="", max_length=100)
    location: str = Field(default="", max_length=100)
    description: str = Field(default="", max_length=500)


class StatusIn(BaseModel):
    status: str = Field(max_length=30)


class DecisionIn(BaseModel):
    approve: bool
    reason: str = Field(default="", max_length=200)


class AssignIn(BaseModel):
    librarian_id: str = Field(max_length=50)


class PolicyIn(BaseModel):
    policy: dict


class BookIn(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    author: str = Field(min_length=1, max_length=100)
    isbn: str = Field(min_length=1, max_length=20)
    category: str = Field(min_length=1, max_length=50)
    publisher: str = Field(default="", max_length=100)
    description: str = Field(default="", max_length=1000)


class BookUpdateIn(BaseModel):
    title: str = Field(default="", max_length=200)
    author: str = Field(default="", max_length=100)
    category: str = Field(default="", max_length=50)
    publisher: str = Field(default="", max_length=100)
    description: str = Field(default="", max_length=1000)


class CopyIn(BaseModel):
    book_id: str = Field(max_length=50)
    quantity: int = Field(default=1, ge=1, le=100)
    condition: str = Field(default="Good", max_length=20)


class PaymentIn(BaseModel):
    user_id: str = Field(max_length=50)
    amount: int = Field(gt=0, le=MAX_MONEY)
    request_id: str = Field(default="", max_length=50)


class IssueIn(BaseModel):
    user_id: str = Field(max_length=50)
    copy_id: str = Field(max_length=50)


class ReturnIn(BaseModel):
    loan_id: str = Field(max_length=50)
    condition: str = Field(default="Good", max_length=20)


class RefundIn(BaseModel):
    payment_id: str = Field(max_length=50)
    amount: int = Field(gt=0, le=MAX_MONEY)
    reason: str = Field(min_length=3, max_length=200)


class MembershipRequestIn(BaseModel):
    library_id: str = Field(max_length=50)


class ReservationIn(BaseModel):
    library_id: str = Field(max_length=50)
    book_id: str = Field(max_length=50)


class RenewalIn(BaseModel):
    loan_id: str = Field(max_length=50)


class ProfileIn(BaseModel):
    name: str = Field(default="", max_length=100)
    old_password: str = Field(default="", max_length=100)
    new_password: str = Field(default="", max_length=100)


@app.get("/")
def home():
    return {"message": "ShelfSpace backend is running"}


@app.post("/auth/register")
def register(data: RegisterIn):
    account_type = data.account_type.strip().lower()
    email = data.email.strip().lower()

    if email == OWNER_EMAIL:
        raise HTTPException(400, "This email cannot be used")

    if one("users", {"email": email}) is not None:
        raise HTTPException(400, "This email is already registered")

    user_id = new_id("USR")
    password = hash_password(data.password)
    created_on = now_text()

    if account_type == "member":
        user = Member(user_id, data.name, email, password, created_on)
    elif account_type == "student":
        user = Student(user_id, data.name, email, password, created_on, today_text())
    elif account_type == "librarian":
        user = Librarian(user_id, data.name, email, password, created_on)
    else:
        raise HTTPException(400, "Account type must be member, student or librarian")

    def work(session):
        add("users", user.to_dict(), session)
        if account_type == "librarian":
            add("librarian_applications", {
                "application_id": new_id("APP"),
                "user_id": user_id,
                "message": data.message,
                "status": "Pending",
                "applied_on": now_text(),
                "decided_on": "",
            }, session)

    in_transaction(work)
    system.add_log(user, "User registered")
    return {"message": "Account created", "user": user.public_info()}


@app.post("/auth/login")
def login(data: LoginIn):
    user_data = one("users", {"email": data.email.strip().lower()})
    if user_data is None or not check_password_hash(data.password, user_data["password"]):
        raise HTTPException(401, "Wrong email or password")
    if user_data["role"] == "superadmin" and user_data["email"] != OWNER_EMAIL:
        raise HTTPException(403, "This account is not the owner account")
    user = make_user(user_data)
    token = create_token(user.user_id)
    system.add_log(user, "User logged in")
    return {
        "token": token,
        "token_type": "bearer",
        "role": user.role,
        "dashboard": user.get_dashboard_type(),
        "user": user.public_info(),
    }


@app.post("/auth/logout")
@login_required
def logout(request: Request):
    payload = request.state.payload
    expires_at = datetime.fromtimestamp(payload["exp"], timezone.utc)
    add("blocked_tokens", {"jti": payload["jti"], "expires_at": expires_at})
    return {"message": "Logged out"}


@app.get("/auth/me")
@login_required
def me(request: Request):
    user = request.state.user
    return {"user": user.public_info(), "dashboard": user.get_dashboard_type()}


@app.get("/public/libraries")
def list_libraries(search: str = ""):
    result = []
    for library in many("libraries", {"status": "Active"}):
        text = (library["name"] + " " + library["location"]).lower()
        if search.lower() in text:
            result.append(public_library(library))
    return sorted(result, key=lambda item: item["name"].lower())


@app.get("/public/libraries/{library_id}")
def library_details(library_id: str):
    library = system.get_library(library_id)
    if library["status"] != "Active":
        raise HTTPException(404, "Library not found")
    return public_library(library)


@app.get("/public/books")
def search_books(library_id: str = "", search: str = "", category: str = ""):
    active_ids = {lib["library_id"] for lib in many("libraries", {"status": "Active"})}
    copies = many("book_copies")
    result = []
    for book in many("books"):
        if book["library_id"] not in active_ids:
            continue
        if library_id != "" and book["library_id"] != library_id:
            continue
        if category != "" and book["category"].lower() != category.lower():
            continue
        text = (book["title"] + " " + book["author"] + " " + book["isbn"]).lower()
        if search.lower() not in text:
            continue
        item = dict(book)
        total = 0
        available = 0
        for copy in copies:
            if copy["book_id"] == book["book_id"]:
                total += 1
                if copy["status"] == "Available":
                    available += 1
        item["total_copies"] = total
        item["available_copies"] = available
        result.append(item)
    return sorted(result, key=lambda item: item["title"].lower())


@app.get("/public/categories")
def list_categories():
    categories = {book["category"] for book in many("books")}
    return sorted(categories)


@app.post("/superadmin/libraries")
@role_required("superadmin")
@log_activity("Library created")
def create_library(request: Request, data: LibraryIn):
    code = data.code.strip().upper()
    if code == "" or data.name.strip() == "" or data.location.strip() == "":
        raise ValueError("Code, name and location are required")
    policy = clean_policy(data.policy, DEFAULT_POLICY)
    library = Library(new_id("LIB"), code, data.name.strip(), data.location.strip(),
                      data.description, "Active", today_text(), "", policy, [])
    add("libraries", library.to_dict())
    return {"message": "Library created", "library_id": library.library_id, "library": library.to_dict()}


@app.get("/superadmin/libraries")
@role_required("superadmin")
def superadmin_libraries(request: Request, search: str = ""):
    people = {user["user_id"]: user for user in many("users")}
    result = []
    for library in many("libraries"):
        text = (library["name"] + " " + library["location"]).lower()
        if search.lower() not in text:
            continue
        item = dict(library)
        librarian = people.get(library["librarian_id"])
        item["librarian_name"] = librarian["name"] if librarian else ""
        result.append(item)
    return sorted(result, key=lambda item: item["name"].lower())


@app.put("/superadmin/libraries/{library_id}")
@role_required("superadmin")
@log_activity("Library updated")
def update_library(library_id: str, request: Request, data: LibraryUpdateIn):
    must_find("libraries", "library_id", library_id)
    values = {}
    if data.name.strip() != "":
        values["name"] = data.name.strip()
    if data.location.strip() != "":
        values["location"] = data.location.strip()
    if data.description != "":
        values["description"] = data.description
    if values:
        change("libraries", {"library_id": library_id}, values)
    return {"message": "Library updated", "library_id": library_id}


@app.patch("/superadmin/libraries/{library_id}/status")
@role_required("superadmin")
@log_activity("Library status changed")
def change_library_status(library_id: str, request: Request, data: StatusIn):
    library = Library(**must_find("libraries", "library_id", library_id))
    library.status = data.status
    change("libraries", {"library_id": library_id}, {"status": library.status})
    return {"message": "Library is now " + library.status, "library_id": library_id}


@app.put("/superadmin/libraries/{library_id}/policy")
@role_required("superadmin")
@log_activity("Library policy changed")
def change_policy(library_id: str, request: Request, data: PolicyIn):
    library = must_find("libraries", "library_id", library_id)
    policy = clean_policy(data.policy, library["policy"])
    change("libraries", {"library_id": library_id}, {"policy": policy})
    return {"message": "Policy updated", "library_id": library_id, "policy": policy}


@app.get("/superadmin/applications")
@role_required("superadmin")
def list_applications(request: Request, status: str = ""):
    people = {user["user_id"]: user for user in many("users")}
    result = []
    for application in many("librarian_applications"):
        if status != "" and application["status"] != status:
            continue
        item = dict(application)
        applicant = people.get(application["user_id"])
        item["name"] = applicant["name"] if applicant else ""
        item["email"] = applicant["email"] if applicant else ""
        result.append(item)
    return sorted(result, key=lambda item: item["applied_on"])


@app.post("/superadmin/applications/{application_id}/decision")
@role_required("superadmin")
@log_activity("Librarian application decided")
def decide_application(application_id: str, request: Request, data: DecisionIn):
    new_status = "Approved" if data.approve else "Rejected"

    def work(session):
        application = must_find("librarian_applications", "application_id", application_id, session)
        changed = change("librarian_applications",
                         {"application_id": application_id, "status": "Pending"},
                         {"status": new_status, "decided_on": now_text()}, session)
        if changed == 0:
            raise HTTPException(400, "This application was already decided")
        system.notify(application["user_id"], "Your librarian application was " + new_status, "", session)

    in_transaction(work)
    return {"message": "Application " + new_status}


@app.post("/superadmin/libraries/{library_id}/assign")
@role_required("superadmin")
@log_activity("Librarian assigned")
def assign_librarian(library_id: str, request: Request, data: AssignIn):
    def work(session):
        library_data = must_find("libraries", "library_id", library_id, session)
        new_librarian = must_find("users", "user_id", data.librarian_id, session)
        if new_librarian["role"] != "librarian":
            raise HTTPException(400, "This user is not a librarian")
        application = one("librarian_applications", {"user_id": data.librarian_id}, session)
        if application is None or application["status"] != "Approved":
            raise HTTPException(400, "This librarian application is not approved")
        if new_librarian["library_id"] != "":
            raise HTTPException(400, "This librarian already has a library. Replace them there first")

        old_librarian_id = library_data["librarian_id"]
        library = Library(**library_data)
        library.assign_librarian(data.librarian_id)
        matched = change("libraries",
                         {"library_id": library_id, "librarian_id": old_librarian_id},
                         {"librarian_id": library.librarian_id,
                          "librarian_history": library.librarian_history}, session)
        if matched == 0:
            raise HTTPException(409, "The library changed. Please try again")

        if old_librarian_id != "":
            change("users", {"user_id": old_librarian_id}, {"library_id": ""}, session)
            system.notify(old_librarian_id, "You are no longer assigned to " + library.name, "", session)
        matched = change("users", {"user_id": data.librarian_id, "role": "librarian", "library_id": ""},
                         {"library_id": library_id}, session)
        if matched == 0:
            raise HTTPException(409, "The librarian changed. Please try again")
        system.notify(data.librarian_id, "You are now the librarian of " + library.name, library_id, session)

    in_transaction(work)
    return {"message": "Librarian assigned", "library_id": library_id}


@app.get("/superadmin/users")
@role_required("superadmin")
def list_users(request: Request, role: str = ""):
    result = []
    for user_data in many("users", {"role": role} if role != "" else {}):
        result.append(make_user(user_data).public_info())
    return sorted(result, key=lambda item: item["name"].lower())


@app.get("/superadmin/payments")
@role_required("superadmin")
def superadmin_payments(request: Request):
    return sorted(many("payments"), key=lambda p: p["paid_on"], reverse=True)


@app.get("/superadmin/refunds")
@role_required("superadmin")
def superadmin_refunds(request: Request):
    return sorted(many("refunds"), key=lambda r: r["refunded_on"], reverse=True)


@app.get("/superadmin/logs")
@role_required("superadmin")
def superadmin_logs(request: Request, limit: int = 100):
    if limit < 1 or limit > 500:
        raise ValueError("limit must be between 1 and 500")
    logs = sorted(many("activity_logs"), key=lambda l: l["created_on"], reverse=True)
    return logs[:limit]


@app.get("/superadmin/dashboard")
@role_required("superadmin")
def superadmin_dashboard(request: Request):
    income = []
    for library in many("libraries"):
        library_id = library["library_id"]
        income.append({
            "library_id": library_id,
            "name": library["name"],
            "collected": system.total_paid(library_id),
            "refunded": system.total_refunded(library_id),
            "pending": system.total_pending(library_id),
        })
    logs = sorted(many("activity_logs"), key=lambda l: l["created_on"], reverse=True)
    return {
        "total_libraries": count("libraries", {}),
        "active_libraries": count("libraries", {"status": "Active"}),
        "total_users": count("users", {}),
        "total_librarians": count("users", {"role": "librarian"}),
        "total_members": count("users", {"role": "member"}),
        "total_students": count("users", {"role": "student"}),
        "total_books": count("books", {}),
        "total_copies": count("book_copies", {}),
        "total_confirmed_payments": system.total_paid(),
        "total_outstanding_dues": system.total_pending(),
        "total_refunds": system.total_refunded(),
        "library_income": income,
        "recent_activity": logs[:10],
    }


@app.post("/superadmin/export")
@role_required("superadmin")
@log_activity("Backup exported")
def export_backup(request: Request):
    files = []
    for name in EXPORT_COLLECTIONS:
        records = many(name)
        if name == "users":
            for record in records:
                record.pop("password", None)
        files.append(save_json_file(name, records))
    return {"message": "Backup files saved", "files": files}


@app.get("/reports/library/{library_id}")
@role_required("superadmin", "librarian")
def library_report(library_id: str, request: Request):
    if not request.state.user.can_access_library(library_id):
        raise HTTPException(403, "You cannot see this library")
    system.get_library(library_id)
    return system.library_report(library_id)


@app.post("/reports/library/{library_id}/export")
@role_required("superadmin", "librarian")
@log_activity("Library report exported")
def export_library_report(library_id: str, request: Request):
    if not request.state.user.can_access_library(library_id):
        raise HTTPException(403, "You cannot see this library")
    system.get_library(library_id)
    path = save_json_file("report_" + library_id, system.library_report(library_id))
    return {"message": "Report saved", "library_id": library_id, "file": path}


@app.get("/librarian/application-status")
@role_required("librarian")
def application_status(request: Request):
    user = request.state.user
    application = one("librarian_applications", {"user_id": user.user_id})
    library = None
    if user.library_id != "":
        library = public_library(system.get_library(user.library_id))
    return {"application": application, "library": library}


@app.get("/librarian/dashboard")
@role_required("librarian")
def librarian_dashboard(request: Request):
    library = system.my_library(request.state.user)
    system.refresh_reservations(library["library_id"])
    return {"library": public_library(library), "stats": system.library_report(library["library_id"])}


@app.get("/librarian/books")
@role_required("librarian")
def librarian_books(request: Request, search: str = "", category: str = ""):
    library = system.my_library(request.state.user)
    copies = many("book_copies", {"library_id": library["library_id"]})
    result = []
    for book in many("books", {"library_id": library["library_id"]}):
        if category != "" and book["category"].lower() != category.lower():
            continue
        text = (book["title"] + " " + book["author"] + " " + book["isbn"]).lower()
        if search.lower() not in text:
            continue
        item = dict(book)
        item["copies"] = [c for c in copies if c["book_id"] == book["book_id"]]
        result.append(item)
    return sorted(result, key=lambda item: item["title"].lower())


@app.post("/librarian/books")
@role_required("librarian")
@log_activity("Book added")
def add_book(request: Request, data: BookIn):
    library = system.my_library(request.state.user, write=True)
    library_id = library["library_id"]
    if data.title.strip() == "" or data.author.strip() == "" or data.isbn.strip() == "":
        raise ValueError("Title, author and ISBN are required")
    if one("books", {"library_id": library_id, "isbn": data.isbn.strip()}) is not None:
        raise HTTPException(400, "This ISBN already exists in your library. Add copies instead")
    book = Book(new_id("BK"), library_id, data.title.strip(), data.author.strip(), data.isbn.strip(),
                data.category.strip(), data.publisher, data.description, today_text())
    add("books", book.to_dict())
    return {"message": "Book added", "library_id": library_id, "book": book.to_dict()}


@app.put("/librarian/books/{book_id}")
@role_required("librarian")
@log_activity("Book edited")
def edit_book(book_id: str, request: Request, data: BookUpdateIn):
    library = system.my_library(request.state.user, write=True)
    book = must_find("books", "book_id", book_id)
    if book["library_id"] != library["library_id"]:
        raise HTTPException(404, "Book not found")
    values = {}
    if data.title.strip() != "":
        values["title"] = data.title.strip()
    if data.author.strip() != "":
        values["author"] = data.author.strip()
    if data.category.strip() != "":
        values["category"] = data.category.strip()
    if data.publisher != "":
        values["publisher"] = data.publisher
    if data.description != "":
        values["description"] = data.description
    if values:
        change("books", {"book_id": book_id}, values)
    return {"message": "Book updated", "library_id": library["library_id"]}


@app.delete("/librarian/books/{book_id}")
@role_required("librarian")
@log_activity("Book removed")
def remove_book(book_id: str, request: Request):
    def work(session):
        library = system.my_library(request.state.user, True, session)
        book = must_find("books", "book_id", book_id, session)
        if book["library_id"] != library["library_id"]:
            raise HTTPException(404, "Book not found")
        if count("book_copies", {"book_id": book_id,
                                 "status": {"$in": ["Borrowed", "Held for Reservation"]}}, session) > 0:
            raise HTTPException(400, "This book has copies that are borrowed or held")
        if count("reservations", {"book_id": book_id, "status": {"$in": ACTIVE_RESERVATION}}, session) > 0:
            raise HTTPException(400, "This book has active reservations")
        db["book_copies"].delete_many({"book_id": book_id}, session=session)
        db["books"].delete_one({"book_id": book_id}, session=session)
        return {"message": "Book removed", "library_id": library["library_id"]}

    return in_transaction(work)


@app.post("/librarian/copies")
@role_required("librarian")
@log_activity("Copies added")
def add_copies(request: Request, data: CopyIn):
    if data.condition not in COPY_CONDITIONS:
        raise ValueError("Condition must be New, Good, Fair or Damaged")

    def work(session):
        library = system.my_library(request.state.user, True, session)
        library_id = library["library_id"]
        book = one("books", {"book_id": data.book_id}, session)
        if book is None or book["library_id"] != library_id:
            raise HTTPException(404, "Book not found in your library")
        copy_ids = []
        for number in range(data.quantity):
            copy = BookCopy(new_id("CP"), data.book_id, library_id, "Available", data.condition, today_text())
            add("book_copies", copy.to_dict(), session)
            copy_ids.append(copy.copy_id)
        system.give_copies_to_queue(library_id, data.book_id, session)
        return {"message": str(data.quantity) + " copies added", "library_id": library_id,
                "copy_ids": copy_ids}

    return in_transaction(work)


@app.patch("/librarian/copies/{copy_id}/status")
@role_required("librarian")
@log_activity("Copy status changed")
def change_copy_status(copy_id: str, request: Request, data: StatusIn):
    if data.status not in ["Damaged", "Lost", "Available"]:
        raise HTTPException(400, "Status must be Damaged, Lost or Available")

    def work(session):
        library = system.my_library(request.state.user, True, session)
        copy_data = must_find("book_copies", "copy_id", copy_id, session)
        if copy_data["library_id"] != library["library_id"]:
            raise HTTPException(404, "Copy not found")
        if copy_data["status"] in ["Borrowed", "Held for Reservation"]:
            raise HTTPException(400, "Return the book or finish the reservation first")
        if data.status == "Available" and copy_data["status"] not in ["Damaged", "Lost"]:
            raise HTTPException(400, "Only damaged or lost copies can be marked usable")
        copy = BookCopy(**copy_data)
        copy.status = data.status
        if data.status == "Damaged":
            copy.condition = "Damaged"
        if data.status == "Available":
            copy.condition = "Good"
        matched = change("book_copies", {"copy_id": copy_id, "status": copy_data["status"]},
                         {"status": copy.status, "condition": copy.condition}, session)
        if matched == 0:
            raise HTTPException(409, "The copy changed. Please try again")
        if data.status == "Available":
            system.give_copies_to_queue(library["library_id"], copy_data["book_id"], session)
        return {"message": "Copy is now " + data.status, "library_id": library["library_id"]}

    return in_transaction(work)


@app.get("/librarian/memberships")
@role_required("librarian")
def librarian_memberships(request: Request, status: str = ""):
    library = system.my_library(request.state.user)
    people = {user["user_id"]: user for user in many("users")}
    query = {"library_id": library["library_id"]}
    if status != "":
        query["status"] = status
    result = []
    for membership in many("memberships", query):
        item = dict(membership)
        person = people.get(membership["user_id"])
        item["user_name"] = person["name"] if person else ""
        item["user_email"] = person["email"] if person else ""
        item["user_role"] = person["role"] if person else ""
        result.append(item)
    return sorted(result, key=lambda item: item["requested_on"])


@app.post("/librarian/memberships/{membership_id}/decision")
@role_required("librarian")
@log_activity("Membership decision")
def decide_membership(membership_id: str, request: Request, data: DecisionIn):
    def work(session):
        library = system.my_library(request.state.user, True, session)
        library_id = library["library_id"]
        membership = must_find("memberships", "membership_id", membership_id, session)
        if membership["library_id"] != library_id:
            raise HTTPException(404, "Membership not found")

        if not data.approve:
            changed = change("memberships", {"membership_id": membership_id, "status": "Requested"},
                             {"status": "Rejected", "note": data.reason}, session)
            message = "Your membership request was rejected"
        else:
            applicant = must_find("users", "user_id", membership["user_id"], session)
            fee = system.membership_fee_for(applicant, library["policy"])
            if fee > 0:
                changed = change("memberships", {"membership_id": membership_id, "status": "Requested"},
                                 {"status": "Pending Payment", "fee": fee}, session)
                if changed == 1:
                    system.create_due(membership["user_id"], library_id, "Membership fee", fee,
                                      membership_id, session)
                message = "Your membership was approved. Please pay " + str(fee) + " at the library counter"
            else:
                values = system.activation_values(library["policy"])
                values["fee"] = 0
                changed = change("memberships", {"membership_id": membership_id, "status": "Requested"},
                                 values, session)
                message = "Your membership is now active"
        if changed == 0:
            raise HTTPException(400, "This request was already decided")
        system.notify(membership["user_id"], message, library_id, session)
        return {"message": message, "library_id": library_id}

    return in_transaction(work)


@app.patch("/librarian/memberships/{membership_id}/status")
@role_required("librarian")
@log_activity("Membership status changed")
def change_membership_status(membership_id: str, request: Request, data: StatusIn):
    library = system.my_library(request.state.user, write=True)
    membership = must_find("memberships", "membership_id", membership_id)
    if membership["library_id"] != library["library_id"]:
        raise HTTPException(404, "Membership not found")
    if data.status == "Suspended" and membership["status"] == "Active":
        pass
    elif data.status == "Active" and membership["status"] == "Suspended":
        pass
    else:
        raise HTTPException(400, "Only Active can become Suspended and Suspended can become Active")
    matched = change("memberships", {"membership_id": membership_id, "status": membership["status"]},
                     {"status": data.status})
    if matched == 0:
        raise HTTPException(409, "The membership changed. Please try again")
    return {"message": "Membership is now " + data.status, "library_id": library["library_id"]}


@app.post("/librarian/students/{user_id}/verify")
@role_required("librarian")
@log_activity("Student verified")
def verify_student(user_id: str, request: Request):
    library = system.my_library(request.state.user, write=True)
    student_data = must_find("users", "user_id", user_id)
    if student_data["role"] != "student":
        raise HTTPException(400, "This user is not a student")
    if one("memberships", {"user_id": user_id, "library_id": library["library_id"]}) is None:
        raise HTTPException(404, "This student has no membership record in your library")
    student = make_user(student_data)
    student.mark_verified()
    change("users", {"user_id": user_id}, {"verified_on": student.verified_on})
    system.notify(user_id, "Your student status was verified until " + student.valid_until(),
                  library["library_id"])
    return {"message": "Student verified", "library_id": library["library_id"],
            "valid_until": student.valid_until()}


@app.get("/librarian/dues")
@role_required("librarian")
def librarian_dues(request: Request, user_id: str = ""):
    library = system.my_library(request.state.user)
    query = {"library_id": library["library_id"], "status": "Pending"}
    if user_id != "":
        query["user_id"] = user_id
    result = []
    for due in many("dues", query):
        item = dict(due)
        item["outstanding"] = due["amount"] - due["paid"]
        result.append(item)
    return sorted(result, key=lambda item: item["created_on"])


@app.post("/librarian/payments")
@role_required("librarian")
@log_activity("Payment confirmed")
def confirm_payment(request: Request, data: PaymentIn):
    def work(session):
        library = system.my_library(request.state.user, True, session)
        payer = one("users", {"user_id": data.user_id}, session)
        if payer is None or payer["role"] not in ["member", "student"]:
            raise HTTPException(404, "User not found")
        payment = system.apply_payment(data.user_id, library["library_id"], data.amount,
                                       request.state.user, data.request_id.strip(), session)
        return {"message": "Payment confirmed", "library_id": library["library_id"], "payment": payment}

    return in_transaction(work)


@app.get("/librarian/payments")
@role_required("librarian")
def librarian_payments(request: Request):
    library = system.my_library(request.state.user)
    payments = many("payments", {"library_id": library["library_id"]})
    return sorted(payments, key=lambda p: p["paid_on"], reverse=True)


@app.post("/librarian/refunds")
@role_required("librarian")
@log_activity("Refund recorded")
def make_refund(request: Request, data: RefundIn):
    def work(session):
        library = system.my_library(request.state.user, True, session)
        refund = system.make_refund(data.payment_id, data.amount, data.reason.strip(),
                                    request.state.user, library, session)
        return {"message": "Refund recorded", "library_id": library["library_id"], "refund": refund}

    return in_transaction(work)


@app.post("/librarian/issue")
@role_required("librarian")
@log_activity("Book issued")
def issue_book(request: Request, data: IssueIn):
    def work(session):
        library = system.my_library(request.state.user, True, session)
        library_id = library["library_id"]
        policy = library["policy"]
        system.expire_reservations(library_id, session)

        borrower = one("users", {"user_id": data.user_id}, session)
        if borrower is None or borrower["role"] not in ["member", "student"]:
            raise HTTPException(404, "Member not found")
        if system.get_active_membership(data.user_id, library_id, session) is None:
            raise HTTPException(403, "This user has no active membership in this library")
        if policy["block_if_dues"] and system.outstanding_total(data.user_id, library_id, session) > 0:
            raise HTTPException(403, "This user has unpaid dues")
        active_loans = count("loans", {"user_id": data.user_id, "library_id": library_id,
                                       "status": "Active"}, session)
        if active_loans >= policy["max_books"]:
            raise HTTPException(400, "Borrowing limit reached")

        copy = must_find("book_copies", "copy_id", data.copy_id, session)
        if copy["library_id"] != library_id:
            raise HTTPException(404, "Copy not found")

        reservation = None
        if copy["status"] == "Held for Reservation":
            reservation = one("reservations", {"copy_id": data.copy_id, "status": "Ready for Collection"}, session)
            if reservation is None or reservation["user_id"] != data.user_id:
                raise HTTPException(400, "This copy is held for another member")
        elif copy["status"] != "Available":
            raise HTTPException(400, "This copy is not available")

        claimed = db["book_copies"].find_one_and_update(
            {"copy_id": data.copy_id, "status": copy["status"]},
            {"$set": {"status": "Borrowed"}}, session=session)
        if claimed is None:
            raise HTTPException(409, "This copy was just taken. Please check again")

        snapshot = {key: policy[key] for key in LOAN_POLICY_KEYS}
        due_date = today_utc() + timedelta(days=policy["borrow_days"])
        loan = Loan(new_id("LN"), data.user_id, library_id, data.copy_id, copy["book_id"],
                    today_text(), due_date.isoformat(), "", "Active", 0, snapshot, [])
        add("loans", loan.to_dict(), session)
        if reservation is not None:
            system.close_reservation(reservation["reservation_id"], "Collected", session)
        system.notify(data.user_id, "Book issued. Due date is " + due_date.isoformat(), library_id, session)
        return {"message": "Book issued", "library_id": library_id, "loan": loan.to_dict()}

    return in_transaction(work)


@app.post("/librarian/return")
@role_required("librarian")
@log_activity("Book returned")
def return_book(request: Request, data: ReturnIn):
    condition = data.condition.strip().capitalize()
    if condition not in ["Good", "Damaged", "Lost"]:
        raise HTTPException(400, "Condition must be Good, Damaged or Lost")

    def work(session):
        library = system.my_library(request.state.user, True, session)
        library_id = library["library_id"]
        loan_data = must_find("loans", "loan_id", data.loan_id, session)
        if loan_data["library_id"] != library_id:
            raise HTTPException(404, "Loan not found")

        loan = Loan(**loan_data)
        today = today_utc()
        new_status = "Lost" if condition == "Lost" else "Returned"
        closed = db["loans"].find_one_and_update(
            {"loan_id": data.loan_id, "status": "Active"},
            {"$set": {"status": new_status, "return_date": today_text()}}, session=session)
        if closed is None:
            raise HTTPException(409, "This loan is already closed")

        if condition == "Lost":
            copy_values = {"status": "Lost"}
            charge_list = [("Replacement charge", loan.policy["replacement_charge"])]
        else:
            days, daily_part, fixed_part = loan.late_charges(today)
            charge_list = [("Borrowing fee", loan.borrowing_fee(today)),
                           ("Late fine", daily_part),
                           ("Fixed late charge", fixed_part)]
            if condition == "Damaged":
                copy_values = {"status": "Damaged", "condition": "Damaged"}
            else:
                copy_values = {"status": "Available"}

        charges = []
        for category, amount in charge_list:
            due = system.create_due(loan.user_id, library_id, category, amount, loan.loan_id, session)
            if due is not None:
                charges.append(due)
        matched = change("book_copies", {"copy_id": loan.copy_id}, copy_values, session)
        if matched == 0:
            raise HTTPException(404, "Copy not found")
        if copy_values["status"] == "Available":
            system.give_copies_to_queue(library_id, loan.book_id, session)
        if len(charges) > 0:
            system.notify(loan.user_id, "Charges were added to your account for a returned book",
                          library_id, session)
        return {"message": "Book return recorded", "library_id": library_id,
                "loan_status": new_status, "charges": charges}

    return in_transaction(work)


@app.get("/librarian/loans")
@role_required("librarian")
def librarian_loans(request: Request, status: str = ""):
    library = system.my_library(request.state.user)
    titles = system.book_titles()
    query = {"library_id": library["library_id"]}
    if status != "":
        query["status"] = status
    result = [system.loan_view(loan, titles) for loan in many("loans", query)]
    return sorted(result, key=lambda item: item["issue_date"], reverse=True)


@app.get("/librarian/reservations")
@role_required("librarian")
def librarian_reservations(request: Request, status: str = ""):
    library = system.my_library(request.state.user)
    system.refresh_reservations(library["library_id"])
    titles = system.book_titles()
    query = {"library_id": library["library_id"]}
    if status != "":
        query["status"] = status
    result = []
    for reservation in many("reservations", query):
        item = dict(reservation)
        item["title"] = titles.get(reservation["book_id"], "")
        result.append(item)
    return sorted(result, key=lambda item: item["created_on"])


@app.get("/librarian/renewals")
@role_required("librarian")
def librarian_renewals(request: Request, status: str = ""):
    library = system.my_library(request.state.user)
    query = {"library_id": library["library_id"]}
    if status != "":
        query["status"] = status
    return sorted(many("renewals", query), key=lambda item: item["requested_on"])


@app.post("/librarian/renewals/{renewal_id}/decision")
@role_required("librarian")
@log_activity("Renewal decision")
def decide_renewal(renewal_id: str, request: Request, data: DecisionIn):
    def work(session):
        library = system.my_library(request.state.user, True, session)
        renewal = must_find("renewals", "renewal_id", renewal_id, session)
        if renewal["library_id"] != library["library_id"]:
            raise HTTPException(404, "Renewal request not found")

        if data.approve:
            loan = must_find("loans", "loan_id", renewal["loan_id"], session)
            problem = system.renewal_problem(loan, session)
            if problem != "":
                raise HTTPException(400, problem)
            claimed = change("renewals", {"renewal_id": renewal_id, "status": "Requested"},
                             {"status": "Approved"}, session, unset=["active_key"])
            if claimed == 0:
                raise HTTPException(400, "This request was already decided")
            old_due = loan["due_date"]
            new_due = (date.fromisoformat(old_due) + timedelta(days=loan["policy"]["renewal_days"])).isoformat()
            result = db["loans"].update_one(
                {"loan_id": loan["loan_id"], "status": "Active", "renewals_used": loan["renewals_used"]},
                {"$set": {"due_date": new_due, "renewals_used": loan["renewals_used"] + 1},
                 "$push": {"renewal_history": {"old_due": old_due, "new_due": new_due,
                                               "renewed_on": now_text()}}},
                session=session)
            if result.matched_count == 0:
                raise HTTPException(409, "The loan changed. Please try again")
            message = "Your renewal was approved. New due date is " + new_due
        else:
            claimed = change("renewals", {"renewal_id": renewal_id, "status": "Requested"},
                             {"status": "Rejected"}, session, unset=["active_key"])
            if claimed == 0:
                raise HTTPException(400, "This request was already decided")
            message = "Your renewal request was rejected"
        system.notify(renewal["user_id"], message, library["library_id"], session)
        return {"message": message, "library_id": library["library_id"]}

    return in_transaction(work)


@app.get("/member/dashboard")
@role_required("member", "student")
def member_dashboard(request: Request):
    user = request.state.user
    titles = system.book_titles()
    names = system.library_names()
    mine = {"user_id": user.user_id}
    loans = [system.loan_view(l, titles) for l in many("loans", {"user_id": user.user_id, "status": "Active"})]
    dues = []
    for due in many("dues", {"user_id": user.user_id, "status": "Pending"}):
        item = dict(due)
        item["outstanding"] = due["amount"] - due["paid"]
        item["library_name"] = names.get(due["library_id"], "")
        dues.append(item)
    payments = sorted(many("payments", mine), key=lambda p: p["paid_on"], reverse=True)
    return {
        "profile": user.public_info(),
        "memberships": many("memberships", mine),
        "borrowed_books": loans,
        "reservations": many("reservations", mine),
        "renewal_requests": many("renewals", mine),
        "outstanding_dues": dues,
        "payment_history": payments,
        "unread_notifications": count("notifications", {"user_id": user.user_id, "is_read": False}),
    }


@app.get("/member/memberships")
@role_required("member", "student")
def my_memberships(request: Request):
    names = system.library_names()
    result = []
    for membership in many("memberships", {"user_id": request.state.user.user_id}):
        item = dict(membership)
        item["library_name"] = names.get(membership["library_id"], "")
        result.append(item)
    return result


@app.post("/member/memberships")
@role_required("member", "student")
@log_activity("Membership requested")
def request_membership(request: Request, data: MembershipRequestIn):
    user = request.state.user

    def work(session):
        library = system.get_library(data.library_id, session)
        if library["status"] != "Active":
            raise HTTPException(400, "This library is not accepting requests right now")
        old = one("memberships", {"user_id": user.user_id, "library_id": data.library_id}, session)
        if old is None:
            membership = Membership(new_id("MEM"), user.user_id, data.library_id, "Requested",
                                    now_text(), 0, "", "", "")
            add("memberships", membership.to_dict(), session)
            membership_id = membership.membership_id
        else:
            matched = change("memberships",
                             {"membership_id": old["membership_id"], "status": {"$nin": OPEN_MEMBERSHIP}},
                             {"status": "Requested", "requested_on": now_text(), "fee": 0,
                              "start_date": "", "expiry_date": "", "note": ""}, session)
            if matched == 0:
                raise HTTPException(400, "You already have a membership or request in this library")
            membership_id = old["membership_id"]
        system.notify(library["librarian_id"], user.name + " requested a membership", data.library_id, session)
        return {"message": "Membership requested", "library_id": data.library_id,
                "membership_id": membership_id}

    return in_transaction(work)


@app.get("/member/loans")
@role_required("member", "student")
def my_loans(request: Request, status: str = ""):
    titles = system.book_titles()
    query = {"user_id": request.state.user.user_id}
    if status != "":
        query["status"] = status
    result = [system.loan_view(loan, titles) for loan in many("loans", query)]
    return sorted(result, key=lambda item: item["issue_date"], reverse=True)


@app.get("/member/reservations")
@role_required("member", "student")
def my_reservations(request: Request):
    user = request.state.user
    for library_id in {r["library_id"] for r in many("reservations", {"user_id": user.user_id})}:
        system.refresh_reservations(library_id)
    titles = system.book_titles()
    result = []
    for reservation in many("reservations", {"user_id": user.user_id}):
        item = dict(reservation)
        item["title"] = titles.get(reservation["book_id"], "")
        result.append(item)
    return sorted(result, key=lambda item: item["created_on"])


@app.post("/member/reservations")
@role_required("member", "student")
@log_activity("Reservation requested")
def reserve_book(request: Request, data: ReservationIn):
    user = request.state.user

    def work(session):
        library = system.get_library(data.library_id, session)
        library_id = library["library_id"]
        if library["status"] != "Active":
            raise HTTPException(400, "This library is not active right now")
        system.expire_reservations(library_id, session)
        if system.get_active_membership(user.user_id, library_id, session) is None:
            raise HTTPException(403, "You need an active membership in this library")
        if library["policy"]["block_if_dues"] and system.outstanding_total(user.user_id, library_id, session) > 0:
            raise HTTPException(403, "Please pay your dues first")
        book = one("books", {"book_id": data.book_id}, session)
        if book is None or book["library_id"] != library_id:
            raise HTTPException(404, "Book not found in this library")

        fee = library["policy"]["reservation_fee"]
        status = "Pending Payment" if fee > 0 else "Confirmed"
        active_key = user.user_id + "|" + library_id + "|" + data.book_id
        if one("reservations", {"active_key": active_key}, session) is not None:
            raise HTTPException(400, "You already have an active reservation for this book")
        reservation = Reservation(new_id("RES"), user.user_id, library_id, data.book_id,
                                  status, now_text(), "", "", "", active_key)
        add("reservations", reservation.to_dict(), session)

        message = "Reservation created"
        if fee > 0:
            due = system.create_due(user.user_id, library_id, "Reservation fee", fee,
                                    reservation.reservation_id, session)
            change("reservations", {"reservation_id": reservation.reservation_id},
                   {"due_id": due["due_id"]}, session)
            message = "Reservation created. Pay " + str(fee) + " at the counter to confirm it"
        else:
            system.give_copies_to_queue(library_id, data.book_id, session)
        return {"message": message, "library_id": library_id, "reservation_id": reservation.reservation_id}

    return in_transaction(work)


@app.post("/member/reservations/{reservation_id}/cancel")
@role_required("member", "student")
@log_activity("Reservation cancelled")
def cancel_reservation(reservation_id: str, request: Request):
    def work(session):
        reservation = must_find("reservations", "reservation_id", reservation_id, session)
        if reservation["user_id"] != request.state.user.user_id:
            raise HTTPException(404, "Reservation not found")
        if reservation["status"] not in ACTIVE_RESERVATION:
            raise HTTPException(400, "This reservation cannot be cancelled")
        system.close_reservation(reservation_id, "Cancelled", session)
        if reservation["due_id"] != "":
            change("dues", {"due_id": reservation["due_id"], "status": "Pending"},
                   {"status": "Cancelled"}, session)
        system.free_held_copy(reservation, session)
        return {"message": "Reservation cancelled", "library_id": reservation["library_id"]}

    return in_transaction(work)


@app.post("/member/renewals")
@role_required("member", "student")
@log_activity("Renewal requested")
def request_renewal(request: Request, data: RenewalIn):
    user = request.state.user
    loan = one("loans", {"loan_id": data.loan_id})
    if loan is None or loan["user_id"] != user.user_id:
        raise HTTPException(404, "Loan not found")
    problem = system.renewal_problem(loan)
    if problem != "":
        raise HTTPException(400, problem)
    renewal = {
        "renewal_id": new_id("REN"),
        "loan_id": data.loan_id,
        "user_id": user.user_id,
        "library_id": loan["library_id"],
        "status": "Requested",
        "requested_on": now_text(),
        "active_key": data.loan_id,
    }
    add("renewals", renewal)
    renewal.pop("active_key")
    return {"message": "Renewal requested", "library_id": loan["library_id"], "renewal": renewal}


@app.get("/member/renewals")
@role_required("member", "student")
def my_renewals(request: Request):
    return many("renewals", {"user_id": request.state.user.user_id})


@app.get("/member/dues")
@role_required("member", "student")
def my_dues(request: Request):
    names = system.library_names()
    result = []
    for due in many("dues", {"user_id": request.state.user.user_id, "status": "Pending"}):
        item = dict(due)
        item["outstanding"] = due["amount"] - due["paid"]
        item["library_name"] = names.get(due["library_id"], "")
        result.append(item)
    return sorted(result, key=lambda item: item["created_on"])


@app.get("/member/payments")
@role_required("member", "student")
def my_payments(request: Request):
    payments = many("payments", {"user_id": request.state.user.user_id})
    return sorted(payments, key=lambda p: p["paid_on"], reverse=True)


@app.get("/member/receipts/{payment_id}")
@role_required("member", "student")
def my_receipt(payment_id: str, request: Request):
    payment = one("payments", {"payment_id": payment_id})
    if payment is None or payment["user_id"] != request.state.user.user_id:
        raise HTTPException(404, "Receipt not found")
    receipt = dict(payment)
    receipt["library_name"] = system.library_names().get(payment["library_id"], "")
    receipt["refunded"] = sum(r["amount"] for r in many("refunds", {"payment_id": payment_id}))
    return receipt


@app.get("/member/notifications")
@role_required("member", "student")
def my_notifications(request: Request):
    notes = many("notifications", {"user_id": request.state.user.user_id})
    return sorted(notes, key=lambda n: n["created_on"], reverse=True)


@app.patch("/member/notifications/{notification_id}/read")
@role_required("member", "student")
def read_notification(notification_id: str, request: Request):
    changed = change("notifications",
                     {"notification_id": notification_id, "user_id": request.state.user.user_id},
                     {"is_read": True})
    if changed == 0:
        raise HTTPException(404, "Notification not found")
    return {"message": "Marked as read"}


@app.put("/member/profile")
@role_required("member", "student")
@log_activity("Profile updated")
def update_profile(request: Request, data: ProfileIn):
    user = request.state.user
    values = {}
    if data.name != "":
        user.name = data.name
        values["name"] = user.name
    if data.new_password != "":
        if not user.password_matches(data.old_password):
            raise HTTPException(400, "Old password is wrong")
        user.set_new_password(data.new_password)
        values["password"] = user.password
    if values:
        change("users", {"user_id": user.user_id}, values)
    return {"message": "Profile updated", "user": user.public_info()}


@app.get("/student/verification")
@role_required("student")
def verification_status(request: Request):
    student = request.state.user
    until = student.valid_until()
    return {
        "verified_on": student.verified_on,
        "valid_until": until,
        "expired": until == "" or until < today_text(),
    }