from datetime import datetime
from flask_sqlalchemy import SQLAlchemy

# Import db from database config instead of main to avoid circular imports
from database import db


class PageView(db.Model):
    """Track all page views for telemetry"""
    __tablename__ = 'page_views'
    
    id = db.Column(db.Integer, primary_key=True)
    session_id = db.Column(db.String(255), nullable=False, index=True)
    path = db.Column(db.String(500), nullable=False)
    referrer = db.Column(db.String(500))
    user_agent = db.Column(db.Text)
    ip_address = db.Column(db.String(45), nullable=False, index=True)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow, nullable=False, index=True)
    screen_resolution = db.Column(db.String(20))
    timezone_offset = db.Column(db.Integer)


class LinkClick(db.Model):
    """Track link clicks for behavioral analysis"""
    __tablename__ = 'link_clicks'
    
    id = db.Column(db.Integer, primary_key=True)
    session_id = db.Column(db.String(255), nullable=False, index=True)
    from_path = db.Column(db.String(500), nullable=False)
    to_path = db.Column(db.String(500), nullable=False)
    anchor_text = db.Column(db.Text)
    click_location = db.Column(db.String(50))  # header, footer, inline, sidebar
    ip_address = db.Column(db.String(45), nullable=False)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow, nullable=False, index=True)
    time_since_last_event = db.Column(db.Integer)  # milliseconds


class LoginAttempt(db.Model):
    """Track login attempts (honeypot capture)"""
    __tablename__ = 'login_attempts'
    
    id = db.Column(db.Integer, primary_key=True)
    session_id = db.Column(db.String(255), nullable=False, index=True)
    username = db.Column(db.String(255), nullable=False)
    password_hash = db.Column(db.String(64))  # SHA256 hash for analysis
    ip_address = db.Column(db.String(45), nullable=False, index=True)
    user_agent = db.Column(db.Text)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow, nullable=False, index=True)
    success = db.Column(db.Boolean, default=False)


class RegistrationAttempt(db.Model):
    """Track registration attempts"""
    __tablename__ = 'registration_attempts'
    
    id = db.Column(db.Integer, primary_key=True)
    session_id = db.Column(db.String(255), nullable=False, index=True)
    email = db.Column(db.String(255))
    username = db.Column(db.String(255))
    ip_address = db.Column(db.String(45), nullable=False, index=True)
    user_agent = db.Column(db.Text)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow, nullable=False, index=True)


class AdminAttempt(db.Model):
    """Track admin login attempts (high-value honeypot)"""
    __tablename__ = 'admin_attempts'
    
    id = db.Column(db.Integer, primary_key=True)
    session_id = db.Column(db.String(255), nullable=False, index=True)
    username = db.Column(db.String(255), nullable=False)
    password_hash = db.Column(db.String(64))  # SHA256 hash
    ip_address = db.Column(db.String(45), nullable=False, index=True)
    user_agent = db.Column(db.Text)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow, nullable=False, index=True)
    success = db.Column(db.Boolean, default=False)


class TrapHit(db.Model):
    """Track honeypot trap hits (automated tools)"""
    __tablename__ = 'trap_hits'
    
    id = db.Column(db.Integer, primary_key=True)
    session_id = db.Column(db.String(255), nullable=False, index=True)
    trap_type = db.Column(db.String(50), nullable=False)  # hidden_link, hidden_input, etc.
    trap_element = db.Column(db.String(255))  # element identifier
    ip_address = db.Column(db.String(45), nullable=False, index=True)
    user_agent = db.Column(db.Text)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow, nullable=False, index=True)


class ReconnaissanceEvent(db.Model):
    """Track sophisticated reconnaissance attempts with threat scoring"""
    __tablename__ = 'reconnaissance_events'
    
    id = db.Column(db.Integer, primary_key=True)
    session_id = db.Column(db.String(255), nullable=False, index=True)
    path = db.Column(db.String(500), nullable=False, index=True)
    category = db.Column(db.String(100), nullable=False, index=True)
    threat_score = db.Column(db.Integer, default=0, nullable=False, index=True)
    tool_detected = db.Column(db.String(100))
    matched_patterns = db.Column(db.Text)
    ip_address = db.Column(db.String(45), nullable=False, index=True)
    user_agent = db.Column(db.Text)
    referrer = db.Column(db.String(500))
    timestamp = db.Column(db.DateTime, default=datetime.utcnow, nullable=False, index=True)


class SessionHeartbeat(db.Model):
    """Track session activity heartbeats"""
    __tablename__ = 'session_heartbeats'
    
    id = db.Column(db.Integer, primary_key=True)
    session_id = db.Column(db.String(255), nullable=False, index=True)
    activity_count = db.Column(db.Integer, default=0)
    ip_address = db.Column(db.String(45), nullable=False)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow, nullable=False, index=True)


class FileUploadAttempt(db.Model):
    """Track file upload attempts (metadata only)"""
    __tablename__ = 'file_upload_attempts'
    
    id = db.Column(db.Integer, primary_key=True)
    session_id = db.Column(db.String(255), nullable=False, index=True)
    filename = db.Column(db.String(255))
    filesize = db.Column(db.BigInteger)
    filetype = db.Column(db.String(100))
    ip_address = db.Column(db.String(45), nullable=False, index=True)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow, nullable=False, index=True)


class AttackSession(db.Model):
    """Aggregate session data for analysis"""
    __tablename__ = 'attack_sessions'
    
    id = db.Column(db.Integer, primary_key=True)
    session_id = db.Column(db.String(255), unique=True, nullable=False, index=True)
    ip_address = db.Column(db.String(45), nullable=False, index=True)
    user_agent = db.Column(db.Text)
    first_seen = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    last_seen = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    page_views = db.Column(db.Integer, default=0)
    login_attempts = db.Column(db.Integer, default=0)
    admin_attempts = db.Column(db.Integer, default=0)
    trap_hits = db.Column(db.Integer, default=0)
    threat_level = db.Column(db.String(20), default='low')  # low, medium, high, critical
    country_code = db.Column(db.String(2))  # For geolocation analysis
    is_bot = db.Column(db.Boolean, default=False)
    notes = db.Column(db.Text)


class GeoLocation(db.Model):
    """Store IP geolocation data for threat intelligence"""
    __tablename__ = 'geo_locations'
    
    id = db.Column(db.Integer, primary_key=True)
    ip_address = db.Column(db.String(45), unique=True, nullable=False, index=True)
    country = db.Column(db.String(100))
    country_code = db.Column(db.String(2), index=True)
    region = db.Column(db.String(100))
    region_name = db.Column(db.String(100))
    city = db.Column(db.String(100))
    zip_code = db.Column(db.String(20))
    latitude = db.Column(db.Float)
    longitude = db.Column(db.Float)
    timezone = db.Column(db.String(50))
    isp = db.Column(db.String(200))
    organization = db.Column(db.String(200))
    as_number = db.Column(db.String(50))
    mobile = db.Column(db.Boolean, default=False)
    proxy = db.Column(db.Boolean, default=False)
    hosting = db.Column(db.Boolean, default=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    last_updated = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)


class BlockedIP(db.Model):
    """Manage blocked IP addresses for threat mitigation"""
    __tablename__ = 'blocked_ips'
    
    id = db.Column(db.Integer, primary_key=True)
    ip_address = db.Column(db.String(45), nullable=False, index=True)
    cidr_range = db.Column(db.String(50))  # For subnet blocking
    block_type = db.Column(db.String(20), nullable=False, default='manual')  # manual, automatic, rule_based
    reason = db.Column(db.String(500), nullable=False)
    severity = db.Column(db.String(20), default='medium')  # low, medium, high, critical
    created_by = db.Column(db.String(100))  # admin user or system
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False, index=True)
    expires_at = db.Column(db.DateTime)  # null = permanent block
    is_active = db.Column(db.Boolean, default=True, nullable=False, index=True)
    hit_count = db.Column(db.Integer, default=0)  # How many times this IP tried to access
    last_attempt = db.Column(db.DateTime)
    notes = db.Column(db.Text)


class BlockingRule(db.Model):
    """Automated blocking rules for threat response"""
    __tablename__ = 'blocking_rules'
    
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    description = db.Column(db.Text)
    rule_type = db.Column(db.String(50), nullable=False)  # failed_logins, trap_hits, country_block, etc.
    threshold = db.Column(db.Integer)  # trigger threshold (e.g., 5 failed logins)
    timeframe = db.Column(db.Integer)  # timeframe in minutes
    block_duration = db.Column(db.Integer)  # block duration in minutes (null = permanent)
    severity = db.Column(db.String(20), default='medium')
    is_active = db.Column(db.Boolean, default=True, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    trigger_count = db.Column(db.Integer, default=0)  # How many times this rule triggered
    last_triggered = db.Column(db.DateTime)


class ThreatIntelligence(db.Model):
    """Aggregate threat intelligence data by IP/Country"""
    __tablename__ = 'threat_intelligence'
    
    id = db.Column(db.Integer, primary_key=True)
    ip_address = db.Column(db.String(45), nullable=False, index=True)
    country_code = db.Column(db.String(2), index=True)
    first_seen = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    last_seen = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    total_visits = db.Column(db.Integer, default=0)
    login_attempts = db.Column(db.Integer, default=0)
    admin_attempts = db.Column(db.Integer, default=0)
    trap_hits = db.Column(db.Integer, default=0)
    threat_score = db.Column(db.Integer, default=0)  # Calculated threat score
    threat_level = db.Column(db.String(20), default='low')
    is_blocked = db.Column(db.Boolean, default=False, index=True)
    attack_patterns = db.Column(db.Text)  # JSON string of attack patterns
    user_agents = db.Column(db.Text)  # JSON string of user agents used


# REALISTIC UNIVERSITY DATA MODELS FOR ENHANCED HONEYPOT DECEPTION

class FakeStudent(db.Model):
    """Realistic Pakistani university student data for honeypot deception"""
    __tablename__ = 'fake_students'
    
    id = db.Column(db.Integer, primary_key=True)
    student_id = db.Column(db.String(20), unique=True, nullable=False, index=True)
    name = db.Column(db.String(255), nullable=False)
    father_name = db.Column(db.String(255))
    email = db.Column(db.String(255), unique=True, nullable=False)
    phone = db.Column(db.String(20))
    address = db.Column(db.Text)
    city = db.Column(db.String(100))
    province = db.Column(db.String(50))
    cnic = db.Column(db.String(20))
    program = db.Column(db.String(100), nullable=False)
    year_level = db.Column(db.String(20))
    semester = db.Column(db.Integer)
    gpa = db.Column(db.Float)
    credit_hours = db.Column(db.Integer)
    status = db.Column(db.String(20), default='Active')  # Active, Probation, Suspended, Graduated
    admission_date = db.Column(db.Date)
    graduation_date = db.Column(db.Date)
    fee_status = db.Column(db.String(20), default='Paid')  # Paid, Pending, Overdue
    scholarship = db.Column(db.String(100))
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class FakeCourse(db.Model):
    """Realistic course catalog for honeypot deception"""
    __tablename__ = 'fake_courses'
    
    id = db.Column(db.Integer, primary_key=True)
    course_code = db.Column(db.String(20), unique=True, nullable=False, index=True)
    course_name = db.Column(db.String(255), nullable=False)
    description = db.Column(db.Text)
    department = db.Column(db.String(100), nullable=False)
    credits = db.Column(db.Integer, nullable=False)
    prerequisites = db.Column(db.String(500))
    instructor_id = db.Column(db.Integer, db.ForeignKey('fake_faculty.id'))
    capacity = db.Column(db.Integer, default=40)
    enrolled = db.Column(db.Integer, default=0)
    schedule = db.Column(db.String(255))
    room = db.Column(db.String(50))
    semester = db.Column(db.String(20))
    academic_year = db.Column(db.String(10))
    status = db.Column(db.String(20), default='Active')  # Active, Inactive, Cancelled
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class FakeFaculty(db.Model):
    """Realistic faculty profiles for honeypot deception"""
    __tablename__ = 'fake_faculty'
    
    id = db.Column(db.Integer, primary_key=True)
    faculty_id = db.Column(db.String(20), unique=True, nullable=False, index=True)
    name = db.Column(db.String(255), nullable=False)
    email = db.Column(db.String(255), unique=True, nullable=False)
    phone = db.Column(db.String(20))
    department = db.Column(db.String(100), nullable=False)
    position = db.Column(db.String(100))  # Professor, Associate Professor, Assistant Professor, Lecturer
    qualification = db.Column(db.String(255))
    experience_years = db.Column(db.Integer)
    specialization = db.Column(db.String(255))
    office_room = db.Column(db.String(20))
    office_hours = db.Column(db.String(255))
    salary = db.Column(db.Integer)
    hire_date = db.Column(db.Date)
    status = db.Column(db.String(20), default='Active')  # Active, Sabbatical, Retired
    research_interests = db.Column(db.Text)
    publications = db.Column(db.Text)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    
    # Relationship
    courses = db.relationship('FakeCourse', backref='instructor', lazy=True)


class FakeEnrollment(db.Model):
    """Student-Course enrollment tracking for realistic data"""
    __tablename__ = 'fake_enrollments'
    
    id = db.Column(db.Integer, primary_key=True)
    student_id = db.Column(db.Integer, db.ForeignKey('fake_students.id'), nullable=False)
    course_id = db.Column(db.Integer, db.ForeignKey('fake_courses.id'), nullable=False)
    semester = db.Column(db.String(20))
    academic_year = db.Column(db.String(10))
    grade = db.Column(db.String(5))  # A+, A, B+, B, C+, C, D, F
    grade_points = db.Column(db.Float)
    attendance_percentage = db.Column(db.Float)
    enrollment_date = db.Column(db.Date, default=datetime.utcnow)
    status = db.Column(db.String(20), default='Enrolled')  # Enrolled, Withdrawn, Completed
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    
    # Unique constraint to prevent duplicate enrollments
    __table_args__ = (db.UniqueConstraint('student_id', 'course_id', 'semester', 'academic_year'),)


class FakeFinancialRecord(db.Model):
    """University financial data for honeypot realism"""
    __tablename__ = 'fake_financial_records'
    
    id = db.Column(db.Integer, primary_key=True)
    student_id = db.Column(db.Integer, db.ForeignKey('fake_students.id'))
    transaction_type = db.Column(db.String(50), nullable=False)  # fee_payment, scholarship, refund, fine
    amount = db.Column(db.Integer, nullable=False)  # Amount in PKR
    description = db.Column(db.String(500))
    semester = db.Column(db.String(20))
    academic_year = db.Column(db.String(10))
    payment_method = db.Column(db.String(50))  # bank_draft, online, cash, cheque
    reference_number = db.Column(db.String(100))
    status = db.Column(db.String(20), default='Completed')  # Pending, Completed, Failed
    transaction_date = db.Column(db.DateTime, default=datetime.utcnow)
    due_date = db.Column(db.Date)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)


class FakeUniversityEvent(db.Model):
    """University events and activities for calendar realism"""
    __tablename__ = 'fake_university_events'
    
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(255), nullable=False)
    description = db.Column(db.Text)
    event_type = db.Column(db.String(50))  # academic, cultural, sports, administrative
    venue = db.Column(db.String(255))
    start_date = db.Column(db.DateTime, nullable=False)
    end_date = db.Column(db.DateTime)
    organizer = db.Column(db.String(255))
    participants_limit = db.Column(db.Integer)
    registration_required = db.Column(db.Boolean, default=False)
    fee = db.Column(db.Integer, default=0)
    status = db.Column(db.String(20), default='Upcoming')  # Upcoming, Ongoing, Completed, Cancelled
    created_at = db.Column(db.DateTime, default=datetime.utcnow)


# ENHANCED ATTACK MONITORING MODELS

class MouseMovement(db.Model):
    """Track mouse movements for behavioral analysis"""
    __tablename__ = 'mouse_movements'
    
    id = db.Column(db.Integer, primary_key=True)
    session_id = db.Column(db.String(255), nullable=False, index=True)
    page_path = db.Column(db.String(500), nullable=False)
    x_coordinate = db.Column(db.Integer)
    y_coordinate = db.Column(db.Integer)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    event_type = db.Column(db.String(20))  # move, click, scroll
    ip_address = db.Column(db.String(45), nullable=False)


class KeystrokePattern(db.Model):
    """Analyze keystroke timing patterns for bot detection"""
    __tablename__ = 'keystroke_patterns'
    
    id = db.Column(db.Integer, primary_key=True)
    session_id = db.Column(db.String(255), nullable=False, index=True)
    field_name = db.Column(db.String(100))  # username, password, etc.
    keystroke_timings = db.Column(db.Text)  # JSON array of timing intervals
    total_time = db.Column(db.Integer)  # Total time to fill field (ms)
    keystroke_count = db.Column(db.Integer)
    average_interval = db.Column(db.Float)
    pattern_score = db.Column(db.Float)  # Bot likelihood score
    timestamp = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    ip_address = db.Column(db.String(45), nullable=False)


class BrowserFingerprint(db.Model):
    """Detailed browser and device fingerprinting"""
    __tablename__ = 'browser_fingerprints'
    
    id = db.Column(db.Integer, primary_key=True)
    session_id = db.Column(db.String(255), nullable=False, index=True)
    fingerprint_hash = db.Column(db.String(64), index=True)  # SHA256 hash of fingerprint
    user_agent = db.Column(db.Text)
    screen_resolution = db.Column(db.String(20))
    color_depth = db.Column(db.Integer)
    timezone = db.Column(db.String(50))
    language = db.Column(db.String(10))
    platform = db.Column(db.String(50))
    plugins = db.Column(db.Text)  # JSON array
    fonts = db.Column(db.Text)  # JSON array
    canvas_fingerprint = db.Column(db.String(64))
    webgl_fingerprint = db.Column(db.String(64))
    audio_fingerprint = db.Column(db.String(64))
    touch_support = db.Column(db.Boolean)
    cookie_enabled = db.Column(db.Boolean)
    local_storage = db.Column(db.Boolean)
    session_storage = db.Column(db.Boolean)
    indexed_db = db.Column(db.Boolean)
    do_not_track = db.Column(db.String(10))
    ip_address = db.Column(db.String(45), nullable=False)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)


class AttackPattern(db.Model):
    """Advanced attack pattern recognition and classification"""
    __tablename__ = 'attack_patterns'
    
    id = db.Column(db.Integer, primary_key=True)
    session_id = db.Column(db.String(255), nullable=False, index=True)
    pattern_type = db.Column(db.String(50), nullable=False)  # brute_force, sql_injection, xss, etc.
    pattern_signature = db.Column(db.String(255))
    confidence_score = db.Column(db.Float)  # 0.0 to 1.0
    evidence = db.Column(db.Text)  # JSON object with evidence details
    severity = db.Column(db.String(20), default='medium')
    mitigated = db.Column(db.Boolean, default=False)
    mitigation_action = db.Column(db.String(255))
    first_detected = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    last_seen = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    occurrence_count = db.Column(db.Integer, default=1)
    ip_address = db.Column(db.String(45), nullable=False, index=True)


class RealTimeAlert(db.Model):
    """Real-time security alerts for immediate threat response"""
    __tablename__ = 'realtime_alerts'
    
    id = db.Column(db.Integer, primary_key=True)
    alert_type = db.Column(db.String(50), nullable=False, index=True)
    severity = db.Column(db.String(20), nullable=False, index=True)  # low, medium, high, critical
    title = db.Column(db.String(255), nullable=False)
    description = db.Column(db.Text)
    ip_address = db.Column(db.String(45), nullable=False, index=True)
    session_id = db.Column(db.String(255), index=True)
    trigger_data = db.Column(db.Text)  # JSON object with trigger details
    status = db.Column(db.String(20), default='active')  # active, acknowledged, resolved
    acknowledged_by = db.Column(db.String(100))
    acknowledged_at = db.Column(db.DateTime)
    resolved_at = db.Column(db.DateTime)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False, index=True)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)