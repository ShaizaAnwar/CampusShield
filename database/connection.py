"""MongoDB Atlas connection manager and index initialization for CampusShield."""

from typing import Optional

from pymongo import ASCENDING, DESCENDING, MongoClient
from pymongo.errors import ConfigurationError, PyMongoError

from config import Config


class DatabaseUnavailableError(Exception):
    """Raised when MongoDB Atlas is not configured or cannot be reached."""


class DatabaseConnection:
    """Manages a shared PyMongo client and database handle."""

    def __init__(self, uri: Optional[str] = None, db_name: Optional[str] = None):
        self.uri = (uri if uri is not None else Config.MONGODB_URI).strip()
        self.db_name = (db_name if db_name is not None else Config.DATABASE_NAME).strip()
        self._client: Optional[MongoClient] = None
        self._db = None
        self._indexes_initialized = False

    def connect(self):
        """Connect to MongoDB Atlas, verify ping, and ensure indexes exist."""
        if not self.uri:
            raise DatabaseUnavailableError(
                "MONGODB_URI is not configured. Add your MongoDB Atlas connection string to the .env file."
            )

        if self._client is not None and self._db is not None:
            return self._db

        try:
            client = MongoClient(self.uri, serverSelectionTimeoutMS=5000)
            client.admin.command("ping")
            self._client = client
            self._db = client[self.db_name]
            if not self._indexes_initialized:
                self._ensure_indexes()
                self._indexes_initialized = True
            return self._db
        except (ConfigurationError, PyMongoError) as exc:
            self._client = None
            self._db = None
            raise DatabaseUnavailableError(
                f"Unable to connect to MongoDB Atlas: {exc}"
            ) from exc

    def _ensure_indexes(self) -> None:
        """Create indexes on users, complaints, audit_logs, and password_resets collections."""
        if self._db is None:
            return

        users = self._db["users"]
        users.create_index([("email", ASCENDING)], unique=True, name="idx_users_email_unique")
        users.create_index(
            [("student_id", ASCENDING)],
            unique=True,
            partialFilterExpression={"student_id": {"$type": "string", "$gt": ""}},
            name="idx_users_student_id_unique",
        )

        complaints = self._db["complaints"]
        complaints.create_index(
            [("reference_number", ASCENDING)],
            unique=True,
            name="idx_complaints_ref_unique",
        )
        complaints.create_index([("student_id", ASCENDING)], name="idx_complaints_student_id")
        complaints.create_index(
            [("assigned_officer_id", ASCENDING)],
            name="idx_complaints_officer_id",
        )
        complaints.create_index([("status", ASCENDING)], name="idx_complaints_status")
        complaints.create_index([("created_at", DESCENDING)], name="idx_complaints_created_at")

        audit_logs = self._db["audit_logs"]
        audit_logs.create_index([("timestamp", DESCENDING)], name="idx_audit_timestamp")
        audit_logs.create_index([("action", ASCENDING)], name="idx_audit_action")
        audit_logs.create_index([("user_id", ASCENDING)], name="idx_audit_user_id")

        password_resets = self._db["password_resets"]
        password_resets.create_index(
            [("token_hash", ASCENDING)], unique=True, name="idx_resets_token_hash_unique"
        )
        password_resets.create_index([("user_id", ASCENDING)], name="idx_resets_user_id")
        password_resets.create_index(
            [("expires_at_dt", ASCENDING)],
            expireAfterSeconds=0,
            name="idx_resets_ttl",
        )

    def get_database(self):
        """Return the connected database instance, connecting lazily if needed."""
        return self.connect()

    def get_collection(self, collection_name: str):
        """Return a PyMongo collection handle."""
        db = self.get_database()
        return db[collection_name]

    def is_connected(self) -> bool:
        """Check whether MongoDB Atlas is reachable."""
        try:
            db = self.get_database()
            db.command("ping")
            return True
        except DatabaseUnavailableError:
            return False

    def close(self) -> None:
        """Close the PyMongo client connection cleanly."""
        if self._client is not None:
            self._client.close()
        self._client = None
        self._db = None
        self._indexes_initialized = False


db_manager = DatabaseConnection()
