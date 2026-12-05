import uuid
from datetime import datetime
from sqlalchemy import BigInteger, String, Integer, Boolean, DateTime, ForeignKey, LargeBinary, UniqueConstraint, func
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.dialects.postgresql import UUID
from app.db.session import Base

class User(Base):
    __tablename__ = "users"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    username: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    identity_key_public: Mapped[str] = mapped_column(String(255), nullable=False)
    registration_id: Mapped[int] = mapped_column(Integer, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


    signed_prekeys: Mapped[list["SignedPreKey"]] = relationship(back_populates="user", cascade="all, delete-orphan")
    one_time_prekeys: Mapped[list["OneTimePreKey"]] = relationship(back_populates="user", cascade= "all, delete-orphan")


class SignedPreKey(Base):
    __tablename__ = "signed_prekeys"
    
    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=False)
    key_id: Mapped[int] = mapped_column(Integer, nullable=False)
    public_key: Mapped[str] = mapped_column(String(255), nullable=False)
    signature: Mapped[str] = mapped_column(String(255), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    user: Mapped["User"] = relationship(back_populates="signed_prekeys")


class OneTimePreKey(Base):
    __tablename__ = "one_time_prekeys"
    # A user can't have two one-time prekeys with the same id.
    __table_args__ = (UniqueConstraint("user_id", "key_id", name="uq_one_time_prekey_user_key"),)

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=False)
    key_id: Mapped[int] = mapped_column(Integer, nullable=False)
    public_key: Mapped[str] = mapped_column(String(255), nullable=False)
    used: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    user: Mapped["User"] = relationship(back_populates="one_time_prekeys")

class QueuedMessage(Base):
    __tablename__ = "queued_messages"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    sender_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=False)
    recipient_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=False)
    # Sequence number, so messages are delivered strictly in the order they were sent.
    # (SQLite stores created_at with one-second precision, so it can't be used for ordering.)
    sequence: Mapped[int] = mapped_column(BigInteger, nullable=False, index=True)
    # libsignal message type: 3 = the first one (PreKeySignalMessage), 2 = a normal one (SignalMessage).
    message_type: Mapped[int] = mapped_column(Integer, nullable=False)
    ciphertext_blob: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    delivered: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())



