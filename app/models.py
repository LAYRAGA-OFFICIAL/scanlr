from sqlalchemy import Column, String, Integer, Float, Boolean, DateTime, Text, JSON, ForeignKey
from sqlalchemy.orm import relationship
from datetime import datetime
from .database import Base


class User(Base):
    __tablename__ = "users"
    id = Column(String, primary_key=True)
    email = Column(String, unique=True, index=True)
    hashed_password = Column(String, default="")
    encrypted_api_key = Column(Text, nullable=True)
    ai_provider = Column(String, default="openai")
    ai_model = Column(String, default="gpt-4o")
    created_at = Column(DateTime, default=datetime.utcnow)


class Scan(Base):
    __tablename__ = "scans"
    id = Column(String, primary_key=True)
    user_id = Column(String, ForeignKey("users.id"), nullable=True)
    target_url = Column(String, index=True)
    ai_provider = Column(String, default="openai")
    ai_model = Column(String, default="gpt-4o")
    scan_mode = Column(String, default="standard")
    status = Column(String, default="queued")
    progress = Column(Integer, default=0)
    risk_score = Column(Float, nullable=True)
    grade = Column(String, nullable=True)
    started_at = Column(DateTime, default=datetime.utcnow)
    finished_at = Column(DateTime, nullable=True)
    duration_sec = Column(Integer, nullable=True)
    error_message = Column(Text, nullable=True)
    findings_count = Column(Integer, default=0)
    tools_enabled = Column(JSON, default=list)

    findings = relationship("Finding", back_populates="scan", cascade="all, delete-orphan")
    logs = relationship("LogEntry", back_populates="scan", cascade="all, delete-orphan")
    technologies = relationship("Technology", back_populates="scan", cascade="all, delete-orphan")
    tool_calls = relationship("ToolCall", back_populates="scan", cascade="all, delete-orphan")
    chat_messages = relationship("ChatMessage", back_populates="scan", cascade="all, delete-orphan")


class Finding(Base):
    __tablename__ = "findings"
    id = Column(Integer, primary_key=True, autoincrement=True)
    scan_id = Column(String, ForeignKey("scans.id"))
    title = Column(String)
    severity = Column(String)
    cvss_score = Column(Float, nullable=True)
    cvss_vector = Column(String, nullable=True)
    description = Column(Text, default="")
    impact = Column(Text, default="")
    remediation = Column(Text, default="")
    references = Column(JSON, default=list)
    evidence = Column(JSON, default=dict)
    confidence = Column(Float, default=0.9)
    is_confirmed = Column(Boolean, default=True)
    is_false_positive = Column(Boolean, default=False)
    tool_source = Column(String, default="unknown")
    created_at = Column(DateTime, default=datetime.utcnow)

    scan = relationship("Scan", back_populates="findings")


class Technology(Base):
    __tablename__ = "technologies"
    id = Column(Integer, primary_key=True, autoincrement=True)
    scan_id = Column(String, ForeignKey("scans.id"))
    category = Column(String)
    name = Column(String)
    version = Column(String, nullable=True)
    confidence = Column(Float, default=0.9)
    evidence = Column(Text, nullable=True)

    scan = relationship("Scan", back_populates="technologies")


class LogEntry(Base):
    __tablename__ = "logs"
    id = Column(Integer, primary_key=True, autoincrement=True)
    scan_id = Column(String, ForeignKey("scans.id"))
    level = Column(String)
    message = Column(Text)
    metadata_json = Column(JSON, default=dict)
    created_at = Column(DateTime, default=datetime.utcnow)

    scan = relationship("Scan", back_populates="logs")


class ToolCall(Base):
    __tablename__ = "tool_calls"
    id = Column(Integer, primary_key=True, autoincrement=True)
    scan_id = Column(String, ForeignKey("scans.id"))
    tool_name = Column(String)
    arguments = Column(JSON, default=dict)
    result_summary = Column(Text)
    duration_ms = Column(Integer, default=0)
    status = Column(String, default="success")
    created_at = Column(DateTime, default=datetime.utcnow)

    scan = relationship("Scan", back_populates="tool_calls")


class ChatMessage(Base):
    __tablename__ = "chat_messages"
    id = Column(Integer, primary_key=True, autoincrement=True)
    scan_id = Column(String, ForeignKey("scans.id"))
    role = Column(String)
    content = Column(Text)
    created_at = Column(DateTime, default=datetime.utcnow)

    scan = relationship("Scan", back_populates="chat_messages")


class AppSettings(Base):
    __tablename__ = "app_settings"
    id = Column(Integer, primary_key=True, default=1)
    default_provider_id = Column(Integer, nullable=True)
    default_model = Column(String, default="gpt-4o")
    # Toggle untuk scan lokal
    allow_local_scan = Column(Boolean, default=False)
    # Legacy fields
    encrypted_openai_key = Column(Text, nullable=True)
    encrypted_anthropic_key = Column(Text, nullable=True)
    encrypted_google_key = Column(Text, nullable=True)
    encrypted_deepseek_key = Column(Text, nullable=True)
    encrypted_groq_key = Column(Text, nullable=True)
    ai_provider = Column(String, default="openai")
    ai_model = Column(String, default="gpt-4o")


class Provider(Base):
    __tablename__ = "providers"
    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String, nullable=False)
    provider_type = Column(String, default="openai")
    base_url = Column(String, nullable=True)
    default_model = Column(String, default="gpt-4o")
    encrypted_api_key = Column(Text, nullable=True)
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime, default=datetime.utcnow)