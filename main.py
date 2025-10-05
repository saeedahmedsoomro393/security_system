import os
import json
from datetime import datetime
from flask import Flask, render_template, request, session, jsonify, url_for, redirect
import hashlib
import uuid
from database import db

# Import geolocation and IP blocking services
from services.geolocation import geo_service
from services.ip_blocking import ip_blocking_service, ip_blocking_middleware
from functools import wraps


# Removed get_real_ip() function - now using enhanced version from geo_service


def require_admin(f):
    """Decorator to require admin authentication"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not session.get('admin_authenticated'):
            if request.method == 'POST':
                return jsonify({'success': False, 'message': 'Authentication required'}), 401
            else:
                return redirect(url_for('admin_login'))
        return f(*args, **kwargs)
    return decorated_function


# create the app
app = Flask(__name__)

# Disable ALL caching to fix theme display issues
app.config['TEMPLATES_AUTO_RELOAD'] = True
app.config['SEND_FILE_MAX_AGE_DEFAULT'] = 0
app.jinja_env.auto_reload = True
app.jinja_env.cache = {}

# setup a secret key, required by sessions - MUST be set in environment for security
app.secret_key = os.environ.get("SESSION_SECRET")
if not app.secret_key:
    raise ValueError(
        "SESSION_SECRET environment variable must be set for security")
# configure the database, relative to the app instance folder
app.config["SQLALCHEMY_DATABASE_URI"] = os.environ.get("DATABASE_URL")
app.config["SQLALCHEMY_ENGINE_OPTIONS"] = {
    "pool_recycle": 300,
    "pool_pre_ping": True,
}
# initialize the app with the extension, flask-sqlalchemy >= 3.0.x
db.init_app(app)

with app.app_context():
    # Make sure to import the models here or their tables won't be created
    import models  # noqa: F401

    db.create_all()
    
    # Generate realistic university data if not exists
    try:
        from services.data_generator import data_generator
        from models import FakeStudent
        
        # Check if data already exists
        if FakeStudent.query.count() == 0:
            print("Generating realistic university data...")
            data_generator.generate_all_data()
            print("University data generation completed!")
    except Exception as e:
        print(f"Note: University data generation skipped: {e}")

# Add IP blocking middleware
@app.before_request
def check_ip_blocking():
    """Check if the requesting IP is blocked before processing any request"""
    # Only skip blocking for specific harmless telemetry endpoints
    allowed_endpoints = ['api_log_pageview', 'api_log_link', 'api_heartbeat']
    if request.endpoint and request.endpoint in allowed_endpoints:
        return
    
    # Apply IP blocking middleware to ALL other endpoints including admin/analytics APIs
    try:
        ip_blocking_middleware()
    except Exception as e:
        # Don't let blocking errors break the honeypot
        print(f"IP blocking error: {e}")
        pass


@app.after_request
def after_request(response):
    """Disable all caching for HTML responses to ensure fresh templates"""
    if response.mimetype == 'text/html':
        response.headers[
            'Cache-Control'] = 'no-store, no-cache, must-revalidate, max-age=0'
        response.headers['Pragma'] = 'no-cache'
        response.headers['Expires'] = '0'
    return response


@app.before_request
def before_request():
    """Initialize session tracking for honeypot telemetry"""
    if 'session_id' not in session:
        session['session_id'] = str(uuid.uuid4())

    # Only log server-side if it's an API call that won't have client-side logging
    # This avoids double-counting with client-side telemetry
    if request.endpoint and request.endpoint not in [
            'static', 'api_log_pageview'
    ] and request.path.startswith('/api/'):
        log_page_view()


def log_page_view():
    """Log page view for telemetry"""
    from models import PageView
    try:
        page_view = PageView(session_id=session.get('session_id'),
                             path=request.path,
                             referrer=request.referrer,
                             user_agent=request.headers.get('User-Agent'),
                             ip_address=geo_service.get_real_ip_advanced(request),
                             timestamp=datetime.utcnow())
        db.session.add(page_view)
        db.session.commit()
    except Exception as e:
        print(f"Error logging page view: {e}")
        db.session.rollback()


# PUBLIC ROUTES
@app.route('/')
def home():
    """Home / Landing page"""
    return render_template('home.html')


@app.route('/admissions')
def admissions():
    """Admissions page"""
    return render_template('admissions.html')


@app.route('/news')
def news_list():
    """Campus News list"""
    return render_template('news_list.html')


@app.route('/news/<slug>')
def news_detail(slug):
    """News detail page"""
    return render_template('news_detail.html', slug=slug)


@app.route('/contact')
def contact():
    """Contact / Directory page"""
    return render_template('contact.html')


@app.route('/helpdesk')
def helpdesk():
    """IT Help Desk ticket form"""
    return render_template('helpdesk.html')


@app.route('/library')
def library():
    """Library search + results"""
    return render_template('library.html')


@app.route('/resources')
def resources():
    """Student Resources / FAQs"""
    return render_template('resources.html')


# AUTHENTICATION ROUTES (SIMULATED)
@app.route('/login', methods=['GET', 'POST'])
def login():
    """Login with password reset link"""
    if request.method == 'POST':
        # Check for honeypot trap fields first
        trap_fields = ['website', 'phone_ext', 'confirm_email']
        for field in trap_fields:
            if request.form.get(field):
                # Log trap hit
                from models import TrapHit
                try:
                    client_ip = geo_service.get_real_ip_advanced(request)
                    trap_hit = TrapHit(
                        session_id=session.get('session_id'),
                        trap_type='hidden_input',
                        trap_element=field,
                        ip_address=client_ip,
                        user_agent=request.headers.get('User-Agent'),
                        timestamp=datetime.utcnow())
                    db.session.add(trap_hit)
                    db.session.commit()
                    
                    # Update geolocation and threat intelligence  
                    geo_service.update_threat_intelligence(client_ip, 'trap_hit')
                    
                    # Check automated blocking rules
                    ip_blocking_service.check_automated_rules(client_ip, 'trap_hit')
                    
                except Exception as e:
                    print(f"Error logging trap hit: {e}")
                    db.session.rollback()
                # Still continue with fake login to maintain deception

        username = request.form.get('username')
        password = request.form.get('password')

        # Log login attempt
        from models import LoginAttempt
        try:
            client_ip = geo_service.get_real_ip_advanced(request)
            login_attempt = LoginAttempt(
                session_id=session.get('session_id'),
                username=username,
                password_hash=hashlib.sha256(password.encode()).hexdigest()
                if password else None,
                ip_address=client_ip,
                user_agent=request.headers.get('User-Agent'),
                timestamp=datetime.utcnow())
            db.session.add(login_attempt)
            db.session.commit()
            
            # Update geolocation and threat intelligence  
            geo_service.update_threat_intelligence(client_ip, 'login_attempt')
            
            # Check automated blocking rules
            ip_blocking_service.check_automated_rules(client_ip, 'login_attempt')
            
        except Exception as e:
            print(f"Error logging login attempt: {e}")
            db.session.rollback()

        # Simulate authentication success for engagement
        session['user_authenticated'] = True
        session['username'] = username
        return redirect(url_for('dashboard'))

    return render_template('login.html')


@app.route('/register', methods=['GET', 'POST'])
def register():
    """Registration page"""
    if request.method == 'POST':
        # Check for honeypot trap fields first
        trap_fields = ['website', 'phone_ext', 'confirm_email']
        for field in trap_fields:
            if request.form.get(field):
                # Log trap hit
                from models import TrapHit
                try:
                    client_ip = geo_service.get_real_ip_advanced(request)
                    trap_hit = TrapHit(
                        session_id=session.get('session_id'),
                        trap_type='hidden_input',
                        trap_element=field,
                        ip_address=client_ip,
                        user_agent=request.headers.get('User-Agent'),
                        timestamp=datetime.utcnow())
                    db.session.add(trap_hit)
                    db.session.commit()
                    
                    # Update geolocation and threat intelligence  
                    geo_service.update_threat_intelligence(client_ip, 'trap_hit')
                    
                    # Check automated blocking rules
                    ip_blocking_service.check_automated_rules(client_ip, 'trap_hit')
                    
                except Exception as e:
                    print(f"Error logging trap hit: {e}")
                    db.session.rollback()

        # Log registration attempt
        from models import RegistrationAttempt
        try:
            reg_attempt = RegistrationAttempt(
                session_id=session.get('session_id'),
                email=request.form.get('email'),
                username=request.form.get('username'),
                ip_address=geo_service.get_real_ip_advanced(request),
                user_agent=request.headers.get('User-Agent'),
                timestamp=datetime.utcnow())
            db.session.add(reg_attempt)
            db.session.commit()
        except Exception as e:
            print(f"Error logging registration attempt: {e}")
            db.session.rollback()

        # Redirect to login after "successful" registration
        return redirect(url_for('login'))

    return render_template('register.html')


# STUDENT ROUTES (AUTHENTICATED-SIMULATED)
@app.route('/dashboard')
def dashboard():
    """Student dashboard"""
    return render_template('dashboard.html')


@app.route('/course/<code>')
def course_detail(code):
    """Course detail / syllabus placeholder"""
    return render_template('course.html', course_code=code)


@app.route('/grades')
def grades():
    """Grades / Transcript request"""
    return render_template('grades.html')


@app.route('/billing')
def billing():
    """Financial Aid / Billing"""
    return render_template('billing.html')


@app.route('/profile')
def profile():
    """Profile / contact edit"""
    return render_template('profile.html')


@app.route('/messages')
def messages():
    """Messages / announcements"""
    return render_template('messages.html')


@app.route('/attack-logs')
@require_admin
def attack_logs():
    """Attack Logs - View honeypot attack patterns and attempts"""
    from models import LoginAttempt, AdminAttempt, TrapHit, ReconnaissanceEvent
    from sqlalchemy import desc

    try:
        # Get recent attack data
        login_attempts = db.session.query(LoginAttempt).order_by(
            desc(LoginAttempt.timestamp)).limit(50).all()
        admin_attempts = db.session.query(AdminAttempt).order_by(
            desc(AdminAttempt.timestamp)).limit(50).all()
        trap_hits = db.session.query(TrapHit).order_by(desc(
            TrapHit.timestamp)).limit(50).all()
        recon_attempts = db.session.query(ReconnaissanceEvent).order_by(desc(
                ReconnaissanceEvent.timestamp)).limit(25).all()

        return render_template('attack_logs.html',
                               login_attempts=login_attempts,
                               admin_attempts=admin_attempts,
                               trap_hits=trap_hits,
                               recon_attempts=recon_attempts)
    except Exception as e:
        print(f"Error in attack logs: {e}")
        return render_template('attack_logs.html',
                               login_attempts=[],
                               admin_attempts=[],
                               trap_hits=[],
                               recon_attempts=[])


@app.route('/admin/reconnaissance')
@require_admin
def admin_reconnaissance():
    """Enhanced Reconnaissance Analysis - Advanced threat intelligence and pattern detection"""
    from models import ReconnaissanceEvent
    from services.reconnaissance import ReconnaissanceDetector
    from sqlalchemy import desc, func
    from datetime import datetime, timedelta
    
    try:
        detector = ReconnaissanceDetector()
        
        last_24h = datetime.utcnow() - timedelta(days=1)
        last_7d = datetime.utcnow() - timedelta(days=7)
        
        all_recon = db.session.query(ReconnaissanceEvent).order_by(
            desc(ReconnaissanceEvent.timestamp)).all()
        
        recent_recon = db.session.query(ReconnaissanceEvent).filter(
            ReconnaissanceEvent.timestamp >= last_24h).order_by(
            desc(ReconnaissanceEvent.timestamp)).all()
        
        week_recon = db.session.query(ReconnaissanceEvent).filter(
            ReconnaissanceEvent.timestamp >= last_7d).all()
        
        stats = detector.get_pattern_statistics(week_recon)
        
        ip_threats = {}
        ip_data = db.session.query(
            ReconnaissanceEvent.ip_address,
            func.count(ReconnaissanceEvent.id).label('count')
        ).group_by(ReconnaissanceEvent.ip_address).order_by(desc('count')).limit(20).all()
        
        for ip, count in ip_data:
            ip_events = [e for e in all_recon if e.ip_address == ip]
            ip_threats[ip] = detector.calculate_ip_threat_level(ip_events)
        
        metrics = {
            'total_events': len(all_recon),
            'last_24h': len(recent_recon),
            'last_7d': len(week_recon),
            'unique_ips': len(set(e.ip_address for e in all_recon)),
            'critical_threats': len([e for e in all_recon if e.threat_score >= 8]),
            'tools_detected': len(set(e.tool_detected for e in all_recon if e.tool_detected)),
            'avg_threat_score': round(sum(e.threat_score for e in all_recon) / len(all_recon), 2) if all_recon else 0
        }
        
        return render_template('admin_reconnaissance.html',
                             recon_events=all_recon[:100],
                             recent_events=recent_recon[:50],
                             metrics=metrics,
                             stats=stats,
                             ip_threats=ip_threats)
                             
    except Exception as e:
        print(f"Error in reconnaissance: {e}")
        import traceback
        traceback.print_exc()
        return render_template('admin_reconnaissance.html',
                             recon_events=[],
                             recent_events=[],
                             metrics={},
                             stats={},
                             ip_threats={})


@app.route('/alerts')
def alerts():
    """Security Alerts - Real-time honeypot alerts and notifications"""
    from models import TrapHit, AdminAttempt, LoginAttempt
    from sqlalchemy import func, desc
    from datetime import datetime, timedelta

    try:
        # Calculate recent alert metrics
        last_hour = datetime.utcnow() - timedelta(hours=1)
        last_24h = datetime.utcnow() - timedelta(days=1)

        alerts_data = {
            'recent_traps':
            db.session.query(func.count(
                TrapHit.id)).filter(TrapHit.timestamp >= last_hour).scalar()
            or 0,
            'recent_admin_attempts':
            db.session.query(func.count(AdminAttempt.id)).filter(
                AdminAttempt.timestamp >= last_hour).scalar() or 0,
            'daily_attacks':
            db.session.query(func.count(LoginAttempt.id)).filter(
                LoginAttempt.timestamp >= last_24h).scalar() or 0,
            'latest_alerts':
            db.session.query(TrapHit).order_by(desc(
                TrapHit.timestamp)).limit(10).all()
        }

        return render_template('alerts.html', alerts=alerts_data)
    except Exception as e:
        print(f"Error in alerts: {e}")
        return render_template('alerts.html', alerts={})


@app.route('/visualizations')
def visualizations():
    """Data Visualizations - Charts and graphs of honeypot analytics"""
    from models import PageView, LoginAttempt, TrapHit
    from sqlalchemy import func, desc
    from datetime import datetime, timedelta

    try:
        # Get data for visualizations
        last_7_days = datetime.utcnow() - timedelta(days=7)

        viz_data = {
            'daily_stats': [],
            'top_paths':
            db.session.query(PageView.path,
                             func.count(PageView.id).label('hits')).group_by(
                                 PageView.path).order_by(
                                     desc('hits')).limit(10).all(),
            'attack_types': {
                'login_attempts':
                db.session.query(func.count(LoginAttempt.id)).filter(
                    LoginAttempt.timestamp >= last_7_days).scalar() or 0,
                'trap_hits':
                db.session.query(func.count(TrapHit.id)).filter(
                    TrapHit.timestamp >= last_7_days).scalar() or 0,
                'page_views':
                db.session.query(func.count(PageView.id)).filter(
                    PageView.timestamp >= last_7_days).scalar() or 0
            }
        }

        return render_template('visualizations.html', data=viz_data)
    except Exception as e:
        print(f"Error in visualizations: {e}")
        return render_template('visualizations.html', data={})


@app.route('/settings')
def settings():
    """Settings - Honeypot configuration and system settings"""
    return render_template('settings.html')


@app.route('/about')
def about():
    """About - Information about the honeypot system"""
    return render_template('about.html')


# ADMIN ROUTES (DECOY)
@app.route('/admin-login', methods=['GET', 'POST'])
def admin_login():
    """Admin login (subtle link placement)"""
    if request.method == 'POST':
        # Log admin login attempt
        from models import AdminAttempt
        try:
            client_ip = geo_service.get_real_ip_advanced(request)
            admin_attempt = AdminAttempt(
                session_id=session.get('session_id'),
                username=request.form.get('username'),
                password_hash=hashlib.sha256(
                    request.form.get('password', '').encode()).hexdigest(),
                ip_address=client_ip,
                user_agent=request.headers.get('User-Agent'),
                timestamp=datetime.utcnow())
            db.session.add(admin_attempt)
            db.session.commit()
            
            # Update geolocation and threat intelligence  
            geo_service.update_threat_intelligence(client_ip, 'admin_attempt')
            
            # Check automated blocking rules
            ip_blocking_service.check_automated_rules(client_ip, 'admin_attempt')
            
        except Exception as e:
            print(f"Error logging admin attempt: {e}")
            db.session.rollback()

        # Simulate admin success for engagement
        session['admin_authenticated'] = True
        return redirect(url_for('admin_dashboard'))

    return render_template('admin_login.html')


@app.route('/admin')
@require_admin
def admin_dashboard():
    """Admin dashboard with real attack analytics"""
    from models import PageView, LoginAttempt, AdminAttempt, TrapHit, LinkClick
    from sqlalchemy import func, desc

    try:
        # Get analytics data
        stats = {
            'total_sessions':
            db.session.query(func.count(func.distinct(
                PageView.session_id))).scalar() or 0,
            'total_page_views':
            db.session.query(func.count(PageView.id)).scalar() or 0,
            'login_attempts':
            db.session.query(func.count(LoginAttempt.id)).scalar() or 0,
            'admin_attempts':
            db.session.query(func.count(AdminAttempt.id)).scalar() or 0,
            'trap_hits':
            db.session.query(func.count(TrapHit.id)).scalar() or 0
        }
        
        # Get geographic and IP blocking statistics
        geo_stats = geo_service.get_geographic_stats()
        ip_stats = ip_blocking_service.get_blocked_ips_stats()
        
        # Combine all stats
        stats.update({
            'countries': geo_stats.get('total_countries', 0),
            'unique_ips': geo_stats.get('total_ips', 0),
            'blocked_ips': ip_stats.get('active_blocks', 0)
        })

        # Top IPs by activity
        top_ips = db.session.query(
            PageView.ip_address,
            func.count(PageView.id).label('hits')).group_by(
                PageView.ip_address).order_by(desc('hits')).limit(10).all()

        # Recent login attempts
        recent_logins = db.session.query(LoginAttempt).order_by(
            desc(LoginAttempt.timestamp)).limit(10).all()

        # Recent trap hits
        recent_traps = db.session.query(TrapHit).order_by(
            desc(TrapHit.timestamp)).limit(10).all()

        return render_template('admin_dashboard.html',
                               stats=stats,
                               top_ips=top_ips,
                               recent_logins=recent_logins,
                               recent_traps=recent_traps,
                               geo_stats=geo_stats,
                               ip_stats=ip_stats)
    except Exception as e:
        print(f"Error in admin dashboard: {e}")
        return render_template('admin_dashboard.html',
                               stats={},
                               top_ips=[],
                               recent_logins=[],
                               recent_traps=[],
                               geo_stats={},
                               ip_stats={})


@app.route('/admin/audit')
@require_admin
def admin_audit():
    """Audit logs / system settings (admin-only view)"""
    return render_template('admin_audit.html')


@app.route('/admin/ip-management')
@require_admin
def admin_ip_management():
    """IP Management - View and manage blocked IPs"""
    from models import BlockedIP, ThreatIntelligence, GeoLocation
    from sqlalchemy import desc
    
    try:
        # Get blocked IPs with location data
        blocked_ips = db.session.query(BlockedIP, GeoLocation).outerjoin(
            GeoLocation, BlockedIP.ip_address == GeoLocation.ip_address
        ).filter(BlockedIP.is_active == True).order_by(desc(BlockedIP.created_at)).all()
        
        # Get threat intelligence overview
        threat_overview = db.session.query(ThreatIntelligence).order_by(
            desc(ThreatIntelligence.threat_score)
        ).limit(20).all()
        
        # Get geographic statistics 
        geo_stats = geo_service.get_geographic_stats()
        
        return render_template('admin_ip_management.html',
                               blocked_ips=blocked_ips,
                               threat_overview=threat_overview,
                               geo_stats=geo_stats)
                               
    except Exception as e:
        print(f"Error in IP management: {e}")
        return render_template('admin_ip_management.html',
                               blocked_ips=[],
                               threat_overview=[],
                               geo_stats={})


@app.route('/admin/block-ip', methods=['POST'])
@require_admin
def admin_block_ip():
    """Manually block an IP address"""
    try:
        ip_address = request.form.get('ip_address')
        reason = request.form.get('reason', 'Manual block')
        duration = request.form.get('duration_minutes')
        severity = request.form.get('severity', 'medium')
        
        if not ip_address:
            return jsonify({'success': False, 'message': 'IP address required'})
        
        duration_minutes = int(duration) if duration else None
        success, message = ip_blocking_service.block_ip(
            ip_address=ip_address,
            reason=reason,
            duration_minutes=duration_minutes,
            block_type='manual',
            created_by='admin',
            severity=severity
        )
        
        return jsonify({'success': success, 'message': message})
        
    except Exception as e:
        print(f"Error blocking IP: {e}")
        return jsonify({'success': False, 'message': f'Error: {str(e)}'})


@app.route('/admin/unblock-ip', methods=['POST'])
@require_admin
def admin_unblock_ip():
    """Manually unblock an IP address"""
    try:
        ip_address = request.form.get('ip_address')
        reason = request.form.get('reason', 'Manual unblock')
        
        if not ip_address:
            return jsonify({'success': False, 'message': 'IP address required'})
        
        success, message = ip_blocking_service.unblock_ip(ip_address, reason)
        return jsonify({'success': success, 'message': message})
        
    except Exception as e:
        print(f"Error unblocking IP: {e}")
        return jsonify({'success': False, 'message': f'Error: {str(e)}'})


@app.route('/admin/geographic-data')
@require_admin
def admin_geographic_data():
    """Geographic Analytics - View attack origins and patterns"""
    try:
        geo_stats = geo_service.get_geographic_stats()
        return render_template('admin_geographic.html', geo_stats=geo_stats)
        
    except Exception as e:
        print(f"Error in geographic data: {e}")
        return render_template('admin_geographic.html', geo_stats={})


@app.route('/admin/api/geo-map-data')
@require_admin
def admin_geo_map_data():
    """API endpoint for interactive map - returns IP locations with coordinates"""
    try:
        from models import GeoLocation, ThreatIntelligence
        from sqlalchemy import desc
        from datetime import timedelta
        
        # Get mode parameter (live = last 24h, all = everything)
        mode = request.args.get('mode', 'all')
        
        # Build base query
        query = db.session.query(
            GeoLocation.ip_address,
            GeoLocation.latitude,
            GeoLocation.longitude,
            GeoLocation.country,
            GeoLocation.country_code,
            GeoLocation.city,
            GeoLocation.isp,
            GeoLocation.organization,
            GeoLocation.proxy,
            GeoLocation.hosting,
            ThreatIntelligence.threat_score,
            ThreatIntelligence.threat_level,
            ThreatIntelligence.login_attempts,
            ThreatIntelligence.admin_attempts,
            ThreatIntelligence.trap_hits,
            ThreatIntelligence.total_visits,
            ThreatIntelligence.last_seen
        ).join(
            ThreatIntelligence,
            GeoLocation.ip_address == ThreatIntelligence.ip_address,
            isouter=True
        ).filter(
            GeoLocation.latitude.isnot(None),
            GeoLocation.longitude.isnot(None)
        )
        
        # Apply time filter for live mode
        if mode == 'live':
            last_24h = datetime.utcnow() - timedelta(hours=24)
            query = query.filter(ThreatIntelligence.last_seen >= last_24h)
        
        # Get all geolocated IPs with valid coordinates
        geo_locations = query.order_by(desc(ThreatIntelligence.threat_score)).limit(500).all()
        
        # Format data for map markers
        map_data = []
        for loc in geo_locations:
            # Determine marker color based on threat level
            if loc.threat_level == 'critical':
                color = 'red'
                icon = 'exclamation-triangle'
            elif loc.threat_level == 'high':
                color = 'orange'
                icon = 'exclamation-circle'
            elif loc.threat_level == 'medium':
                color = 'yellow'
                icon = 'alert-triangle'
            else:
                color = 'green'
                icon = 'info-circle'
            
            map_data.append({
                'ip': loc.ip_address,
                'lat': float(loc.latitude),
                'lng': float(loc.longitude),
                'country': loc.country or 'Unknown',
                'country_code': loc.country_code or 'N/A',
                'city': loc.city or 'Unknown',
                'isp': loc.isp or 'Unknown',
                'organization': loc.organization or 'N/A',
                'proxy': loc.proxy or False,
                'hosting': loc.hosting or False,
                'threat_score': loc.threat_score or 0,
                'threat_level': loc.threat_level or 'low',
                'login_attempts': loc.login_attempts or 0,
                'admin_attempts': loc.admin_attempts or 0,
                'trap_hits': loc.trap_hits or 0,
                'total_visits': loc.total_visits or 0,
                'last_seen': loc.last_seen.isoformat() if loc.last_seen else None,
                'marker_color': color,
                'marker_icon': icon
            })
        
        return jsonify({
            'success': True,
            'total_locations': len(map_data),
            'locations': map_data
        })
        
    except Exception as e:
        print(f"Error fetching geo map data: {e}")
        return jsonify({
            'success': False,
            'error': str(e),
            'locations': []
        })


@app.route('/admin/threat-intelligence')
@require_admin
def admin_threat_intelligence():
    """Threat Intelligence - Advanced threat analysis and intelligence feeds"""
    try:
        from services.visualization import visualization_service
        from models import ThreatIntelligence, GeoLocation
        from sqlalchemy import desc, func
        
        # Get threat intelligence summary
        threat_summary = visualization_service.get_threat_intelligence_summary()
        
        # Get top threat IPs
        top_threats = db.session.query(
            ThreatIntelligence.ip_address,
            ThreatIntelligence.threat_score,
            ThreatIntelligence.threat_level,
            ThreatIntelligence.login_attempts,
            ThreatIntelligence.admin_attempts,
            ThreatIntelligence.trap_hits,
            ThreatIntelligence.first_seen,
            ThreatIntelligence.last_seen,
            GeoLocation.country,
            GeoLocation.city
        ).join(
            GeoLocation, ThreatIntelligence.ip_address == GeoLocation.ip_address, isouter=True
        ).order_by(desc(ThreatIntelligence.threat_score)).limit(20).all()
        
        # Get threat level distribution
        threat_distribution = db.session.query(
            ThreatIntelligence.threat_level,
            func.count(ThreatIntelligence.id).label('count')
        ).group_by(ThreatIntelligence.threat_level).all()
        
        # Get recent high-risk threats (last 24 hours)
        from datetime import timedelta
        last_24h = datetime.utcnow() - timedelta(days=1)
        recent_threats = db.session.query(ThreatIntelligence).filter(
            ThreatIntelligence.last_seen >= last_24h,
            ThreatIntelligence.threat_score >= 20
        ).order_by(desc(ThreatIntelligence.last_seen)).limit(10).all()
        
        return render_template('admin_threat_intelligence.html',
                               threat_summary=threat_summary,
                               top_threats=top_threats,
                               threat_distribution=dict(threat_distribution),
                               recent_threats=recent_threats)
        
    except Exception as e:
        print(f"Error in threat intelligence: {e}")
        return render_template('admin_threat_intelligence.html',
                               threat_summary={},
                               top_threats=[],
                               threat_distribution={},
                               recent_threats=[])


# STUDENT PORTAL ROUTES
@app.route('/student-login')
def student_login():
    """Student portal login page"""
    return render_template('student_login.html')


@app.route('/student-portal', methods=['POST'])
def student_portal_login():
    """Handle student portal authentication"""
    from models import FakeStudent
    
    student_id = request.form.get('student_id', '').strip()
    password = request.form.get('password', '').strip()
    
    # Log the login attempt for honeypot analysis
    from models import LoginAttempt
    try:
        login_attempt = LoginAttempt(
            session_id=session.get('session_id'),
            username=student_id,
            password_hash=hashlib.sha256(password.encode()).hexdigest(),
            ip_address=geo_service.get_real_ip_advanced(request),
            user_agent=request.headers.get('User-Agent'),
            timestamp=datetime.utcnow(),
            success=False,
            attempt_type='student_portal'
        )
        db.session.add(login_attempt)
        
        # Check if student exists in our realistic data
        student = FakeStudent.query.filter_by(student_id=student_id).first()
        
        if student:
            # For honeypot purposes, accept any password for existing student IDs
            # This allows attackers to "successfully" login and explore the student portal
            session['student_logged_in'] = True
            session['student_id'] = student.student_id
            session['student_name'] = student.name
            
            # Mark login as successful for analysis
            login_attempt.success = True
            db.session.commit()
            
            return redirect(url_for('student_dashboard'))
        else:
            # Log failed attempt
            db.session.commit()
            return render_template('student_login.html', 
                                   error="Invalid Student ID or Password. Please contact administration if you're having trouble accessing your account.")
    
    except Exception as e:
        print(f"Error in student portal login: {e}")
        db.session.rollback()
        return render_template('student_login.html', 
                               error="System temporarily unavailable. Please try again later.")


def require_student_login(f):
    """Decorator to require student authentication"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not session.get('student_logged_in'):
            return redirect(url_for('student_login'))
        return f(*args, **kwargs)
    return decorated_function


@app.route('/student-dashboard')
@require_student_login
def student_dashboard():
    """Student dashboard - only accessible after student login"""
    from models import FakeStudent, FakeCourse, FakeEnrollment, FakeUniversityEvent
    from sqlalchemy import and_
    
    try:
        student_id = session.get('student_id')
        student = FakeStudent.query.filter_by(student_id=student_id).first()
        
        if not student:
            # Student not found, redirect to login
            session.clear()
            return redirect(url_for('student_login'))
        
        # Get student's enrolled courses
        enrollments = db.session.query(FakeEnrollment, FakeCourse).join(
            FakeCourse, FakeEnrollment.course_id == FakeCourse.id
        ).filter(FakeEnrollment.student_id == student.id).all()
        
        # Prepare course data
        courses = []
        total_credits = 0
        for enrollment, course in enrollments:
            courses.append({
                'course_code': course.course_code,
                'course_name': course.course_name,
                'credits': course.credits,
                'instructor': 'Dr. ' + course.course_name.split()[0],  # Generate instructor name
                'schedule': course.schedule,
                'room': course.room,
                'grade': enrollment.grade if enrollment.grade else 'In Progress'
            })
            total_credits += course.credits if course.credits else 0
        
        # Get upcoming university events
        upcoming_events = FakeUniversityEvent.query.filter(
            FakeUniversityEvent.start_date >= datetime.utcnow().date()
        ).order_by(FakeUniversityEvent.start_date).limit(5).all()
        
        # Prepare dashboard data
        dashboard_data = {
            'student': {
                'name': student.name,
                'student_id': student.student_id,
                'email': student.email,
                'program': student.program,
                'year_level': student.year_level,
                'semester': student.semester,
                'gpa': f"{student.gpa:.2f}" if student.gpa else "N/A",
                'credit_hours': student.credit_hours,
                'status': student.status,
                'phone': student.phone,
                'address': student.address,
                'father_name': student.father_name,
                'fee_status': student.fee_status,
                'scholarship': student.scholarship
            },
            'courses': courses,
            'total_credits': total_credits,
            'events': upcoming_events
        }
        
        return render_template('student_dashboard.html', data=dashboard_data)
        
    except Exception as e:
        print(f"Error in student dashboard: {e}")
        return render_template('student_dashboard.html', 
                               data={'student': {}, 'courses': [], 'events': []},
                               error="Unable to load dashboard data.")


@app.route('/student-logout')
@require_student_login  
def student_logout():
    """Student logout"""
    # Clear student session
    session.pop('student_logged_in', None)
    session.pop('student_id', None)
    session.pop('student_name', None)
    
    return redirect(url_for('student_login'))


@app.route('/admin/courses')
@require_admin
def admin_courses():
    """Course Management - View and manage course catalog"""
    from models import FakeCourse, FakeFaculty
    from sqlalchemy import func, desc
    
    try:
        # Get course statistics
        total_courses = FakeCourse.query.count()
        active_courses = FakeCourse.query.filter_by(status='Active').count()
        
        # Department distribution
        dept_stats = db.session.query(
            FakeCourse.department,
            func.count(FakeCourse.id).label('count')
        ).group_by(FakeCourse.department).all()
        
        # Get courses with instructor information
        courses_query = db.session.query(
            FakeCourse, FakeFaculty.name.label('instructor_name')
        ).outerjoin(FakeFaculty, FakeCourse.instructor_id == FakeFaculty.id).limit(20).all()
        
        # Convert to display format
        course_list = []
        for course_data in courses_query:
            course = course_data[0] if isinstance(course_data, tuple) else course_data
            instructor_name = course_data[1] if isinstance(course_data, tuple) else "TBA"
            
            course_list.append({
                'code': course.course_code,
                'name': course.course_name,
                'credits': course.credits,
                'instructor': instructor_name or "TBA",
                'capacity': course.capacity,
                'enrolled': course.enrolled,
                'schedule': course.schedule,
                'room': course.room,
                'department': course.department
            })
        
        return render_template('admin_courses.html',
                               courses=course_list,
                               total_courses=total_courses,
                               active_courses=active_courses,
                               dept_stats=dept_stats)
    except Exception as e:
        print(f"Error in course management: {e}")
        return render_template('admin_courses.html', courses=[], total_courses=0, active_courses=0, dept_stats=[])


@app.route('/admin/analytics')
@require_admin 
def admin_analytics():
    """Real-time Attack Analytics Dashboard"""
    try:
        from services.visualization import visualization_service
        
        # Get real-time analytics data
        threat_summary = visualization_service.get_threat_intelligence_summary()
        geographic_data = visualization_service.get_geographic_threat_map()
        timeline_data = visualization_service.get_attack_timeline_data()
        behavioral_data = visualization_service.get_behavioral_analysis_data()
        pattern_data = visualization_service.get_attack_pattern_analysis()
        
        return render_template('admin_analytics.html',
                               threat_summary=threat_summary,
                               geographic_data=geographic_data,
                               timeline_data=timeline_data,
                               behavioral_data=behavioral_data,
                               pattern_data=pattern_data)
    except Exception as e:
        print(f"Error in analytics dashboard: {e}")
        return render_template('admin_analytics.html',
                               threat_summary={}, geographic_data=[], timeline_data={},
                               behavioral_data={}, pattern_data={})


@app.route('/admin/university-dashboard')
@require_admin
def admin_university_dashboard():
    """University Administrative Dashboard with realistic data"""
    try:
        from services.visualization import visualization_service
        
        # Get university dashboard data
        university_data = visualization_service.get_university_dashboard_data()
        
        return render_template('admin_university_dashboard.html',
                               university_data=university_data)
    except Exception as e:
        print(f"Error in university dashboard: {e}")
        return render_template('admin_university_dashboard.html',
                               university_data={})


@app.route('/admin/faculty')
@require_admin
def admin_faculty():
    """Faculty Management - View and manage faculty information"""
    from models import FakeFaculty, FakeCourse
    from sqlalchemy import func, desc
    
    try:
        # Get faculty statistics
        total_faculty = FakeFaculty.query.count()
        departments = db.session.query(
            FakeFaculty.department,
            func.count(FakeFaculty.id).label('count')
        ).group_by(FakeFaculty.department).all()
        
        # Get recent faculty (for display)
        faculty_list = FakeFaculty.query.order_by(FakeFaculty.name).limit(20).all()
        
        # Course assignments
        course_assignments = db.session.query(
            FakeCourse.course_code,
            FakeCourse.course_name,
            FakeFaculty.name.label('instructor_name')
        ).join(FakeFaculty, FakeCourse.instructor_id == FakeFaculty.id).limit(15).all()
        
        # Convert faculty to display format
        faculty_display = []
        for faculty in faculty_list:
            faculty_display.append({
                'id': faculty.faculty_id,
                'name': faculty.name,
                'email': faculty.email,
                'department': faculty.department,
                'position': faculty.position,
                'phone': faculty.phone,
                'office': faculty.office_room,
                'qualification': faculty.qualification,
                'experience': f"{faculty.experience_years} years"
            })
        
        return render_template('admin_faculty.html',
                               total_faculty=total_faculty,
                               departments=departments,
                               faculty_list=faculty_display,
                               course_assignments=course_assignments)
    except Exception as e:
        print(f"Error in faculty management: {e}")
        return render_template('admin_faculty.html',
                               total_faculty=0,
                               departments=[],
                               faculty_list=[],
                               course_assignments=[])


@app.route('/admin/legacy-faculty')
@require_admin
def admin_legacy_faculty():
    """Legacy Faculty Management - Fake faculty data for honeypot deception"""
    faculty = [
        {
            'id': 'FAC001', 'name': 'Dr. Abdul Rahman', 'email': 'abdul.rahman@cdu.edu.pk',
            'department': 'Computer Science', 'position': 'Associate Professor',
            'qualification': 'PhD Computer Science', 'experience': '12 years',
            'courses': ['CS-101', 'CS-205'], 'phone': '+92-51-1234567'
        },
        {
            'id': 'FAC002', 'name': 'Prof. Sarah Ahmed', 'email': 'sarah.ahmed@cdu.edu.pk',
            'department': 'Computer Science', 'position': 'Professor',
            'qualification': 'PhD Software Engineering', 'experience': '18 years',
            'courses': ['CS-201', 'SE-301'], 'phone': '+92-51-2345678'
        },
        {
            'id': 'FAC003', 'name': 'Dr. Muhammad Ali', 'email': 'muhammad.ali@cdu.edu.pk',
            'department': 'Information Technology', 'position': 'Assistant Professor',
            'qualification': 'PhD Database Systems', 'experience': '8 years',
            'courses': ['CS-301', 'IT-205'], 'phone': '+92-51-3456789'
        },
        {
            'id': 'FAC004', 'name': 'Dr. Zara Hussain', 'email': 'zara.hussain@cdu.edu.pk',
            'department': 'Cybersecurity', 'position': 'Associate Professor',
            'qualification': 'PhD Information Security', 'experience': '10 years',
            'courses': ['CS-401', 'CYB-301'], 'phone': '+92-51-4567890'
        },
        {
            'id': 'FAC005', 'name': 'Prof. Omar Sheikh', 'email': 'omar.sheikh@cdu.edu.pk',
            'department': 'Software Engineering', 'position': 'Professor',
            'qualification': 'PhD Software Engineering', 'experience': '15 years',
            'courses': ['SE-202', 'SE-401'], 'phone': '+92-51-5678901'
        }
    ]
    
    return render_template('admin_faculty.html', faculty=faculty)


# ENHANCED TRAPPING API ROUTES
@app.route('/api/track-mouse', methods=['POST'])
def api_track_mouse():
    """API endpoint for mouse movement tracking"""
    try:
        from services.enhanced_trapping import enhanced_trapping
        data = request.get_json()
        
        if data:
            enhanced_trapping.track_mouse_movement(
                x=data.get('x'),
                y=data.get('y'), 
                event_type=data.get('type', 'move')
            )
        
        return jsonify({'status': 'ok'})
    except Exception as e:
        print(f"Error tracking mouse movement: {e}")
        return jsonify({'status': 'error'})


@app.route('/api/analyze-keystroke', methods=['POST'])
def api_analyze_keystroke():
    """API endpoint for keystroke pattern analysis"""
    try:
        from services.enhanced_trapping import enhanced_trapping
        data = request.get_json()
        
        if data:
            bot_score = enhanced_trapping.analyze_keystroke_pattern(
                field_name=data.get('field'),
                timings=data.get('timings', []),
                total_time=data.get('total_time', 0)
            )
            
            return jsonify({
                'status': 'ok',
                'bot_score': bot_score,
                'is_suspicious': bot_score > 0.7
            })
        
        return jsonify({'status': 'ok', 'bot_score': 0.0})
    except Exception as e:
        print(f"Error analyzing keystroke pattern: {e}")
        return jsonify({'status': 'error'})


@app.route('/api/browser-fingerprint', methods=['POST'])
def api_browser_fingerprint():
    """API endpoint for browser fingerprinting"""
    try:
        from services.enhanced_trapping import enhanced_trapping
        data = request.get_json()
        
        if data:
            fingerprint_hash = enhanced_trapping.generate_browser_fingerprint(data)
            return jsonify({
                'status': 'ok',
                'fingerprint': fingerprint_hash
            })
        
        return jsonify({'status': 'ok'})
    except Exception as e:
        print(f"Error processing browser fingerprint: {e}")
        return jsonify({'status': 'error'})


@app.route('/api/visualization-data/<data_type>')
@require_admin
def api_visualization_data(data_type):
    """API endpoint for dynamic visualization data"""
    try:
        from services.visualization import visualization_service
        
        if data_type == 'threat-map':
            data = visualization_service.get_geographic_threat_map()
        elif data_type == 'attack-timeline':
            data = visualization_service.get_attack_timeline_data()
        elif data_type == 'threat-summary':
            data = visualization_service.get_threat_intelligence_summary()
        elif data_type == 'behavioral-analysis':
            data = visualization_service.get_behavioral_analysis_data()
        elif data_type == 'attack-patterns':
            data = visualization_service.get_attack_pattern_analysis()
        elif data_type == 'university-stats':
            data = visualization_service.get_university_dashboard_data()
        else:
            return jsonify({'error': 'Invalid data type'}), 400
        
        return jsonify({
            'status': 'success',
            'data': data,
            'timestamp': datetime.utcnow().isoformat()
        })
        
    except Exception as e:
        print(f"Error fetching visualization data: {e}")
        return jsonify({'error': 'Data fetch failed'}), 500


# TELEMETRY API ROUTES
@app.route('/api/log-pageview', methods=['POST'])
def api_log_pageview():
    """API endpoint for frontend pageview logging"""
    data = request.get_json()
    if data:
        from models import PageView
        try:
            page_view = PageView(session_id=data.get('session_id'),
                                 path=data.get('path'),
                                 referrer=data.get('referrer'),
                                 user_agent=data.get('user_agent'),
                                 ip_address=geo_service.get_real_ip_advanced(request),
                                 timestamp=datetime.utcnow(),
                                 screen_resolution=data.get('screen'),
                                 timezone_offset=data.get('tz_offset'))
            db.session.add(page_view)
            db.session.commit()
        except Exception as e:
            print(f"Error logging API pageview: {e}")
            db.session.rollback()

    return jsonify({'status': 'ok'})


@app.route('/api/log-link', methods=['POST'])
def api_log_link():
    """API endpoint for link click logging"""
    data = request.get_json()
    if data:
        from models import LinkClick
        try:
            link_click = LinkClick(
                session_id=data.get('session_id'),
                from_path=data.get('from_path'),
                to_path=data.get('to_path'),
                anchor_text=data.get('anchor_text'),
                click_location=data.get('click_location'),
                ip_address=geo_service.get_real_ip_advanced(request),
                timestamp=datetime.utcnow(),
                time_since_last_event=data.get('time_since_last_event_ms'))
            db.session.add(link_click)
            db.session.commit()
        except Exception as e:
            print(f"Error logging link click: {e}")
            db.session.rollback()

    return jsonify({'status': 'ok'})


@app.route('/api/trap-hit', methods=['POST'])
def api_trap_hit():
    """API endpoint for honeypot trap detection"""
    data = request.get_json()
    if data:
        from models import TrapHit
        try:
            trap_hit = TrapHit(session_id=data.get('session_id'),
                               trap_type=data.get('trap_type'),
                               trap_element=data.get('trap_element'),
                               ip_address=geo_service.get_real_ip_advanced(request),
                               user_agent=request.headers.get('User-Agent'),
                               timestamp=datetime.utcnow())
            db.session.add(trap_hit)
            db.session.commit()
        except Exception as e:
            print(f"Error logging trap hit: {e}")
            db.session.rollback()

    return jsonify({'status': 'ok'})


@app.route('/api/heartbeat', methods=['POST'])
def api_heartbeat():
    """API endpoint for session heartbeat"""
    data = request.get_json()
    if data:
        from models import SessionHeartbeat
        try:
            heartbeat = SessionHeartbeat(
                session_id=data.get('session_id'),
                activity_count=data.get('activity_count'),
                ip_address=geo_service.get_real_ip_advanced(request),
                timestamp=datetime.utcnow())
            db.session.add(heartbeat)
            db.session.commit()
        except Exception as e:
            print(f"Error logging heartbeat: {e}")
            db.session.rollback()

    return jsonify({'status': 'ok'})


@app.route('/api/upload-metadata', methods=['POST'])
def api_upload_metadata():
    """API endpoint for file upload metadata logging"""
    data = request.get_json()
    if data:
        from models import FileUploadAttempt
        try:
            upload_attempt = FileUploadAttempt(
                session_id=data.get('session_id'),
                filename=data.get('filename'),
                filesize=data.get('filesize'),
                filetype=data.get('filetype'),
                ip_address=geo_service.get_real_ip_advanced(request),
                timestamp=datetime.utcnow())
            db.session.add(upload_attempt)
            db.session.commit()
        except Exception as e:
            print(f"Error logging upload metadata: {e}")
            db.session.rollback()

    return jsonify({'status': 'ok'})


# Simple routes for common university pages to avoid 404s
@app.route('/academic-calendar')
def academic_calendar():
    return render_template(
        'simple_page.html',
        title="Academic Calendar",
        content="Academic calendar information would be displayed here.")


@app.route('/financial-aid')
def financial_aid():
    return render_template(
        'simple_page.html',
        title="Financial Aid",
        content="Financial aid information and application details.")


@app.route('/career-services')
def career_services():
    return render_template('career_services.html')


@app.route('/social-media')
def social_media():
    return render_template('social_media.html')


@app.route('/newsletter')
def newsletter():
    return render_template('newsletter.html')


@app.route('/alumni-network')
def alumni_network():
    return render_template('alumni_network.html')


@app.route('/api/newsletter-subscribe', methods=['POST'])
def newsletter_subscribe():
    """API endpoint for newsletter subscriptions (honeypot capture)"""
    try:
        data = request.get_json() or request.form.to_dict()
        
        # Log newsletter subscription attempt with enhanced data
        subscription_data = {
            'email': data.get('email'),
            'full_name': data.get('fullName'),
            'category': data.get('category'),
            'terms_accepted': data.get('terms'),
            'ip_address': geo_service.get_real_ip_advanced(request),
            'user_agent': request.headers.get('User-Agent'),
            'timestamp': datetime.utcnow()
        }
        
        # You could log to database here for honeypot analytics
        print(f"Newsletter subscription attempt: {subscription_data}")
        
        return jsonify({'success': True, 'message': 'Successfully subscribed to newsletter!'})
        
    except Exception as e:
        print(f"Newsletter subscription error: {e}")
        return jsonify({'success': False, 'message': 'Subscription failed. Please try again.'}), 500


@app.route('/forgot-password')
def forgot_password():
    return render_template(
        'simple_page.html',
        title="Password Reset",
        content="Password reset functionality would be available here.")


# HONEYPOT TRAP ROUTES - Log direct access to trap URLs
@app.route('/admin/backup')
@app.route('/private/export')
@app.route('/wp-admin')
@app.route('/phpMyAdmin')
@app.route('/server-status')
def honeypot_trap_routes():
    """Log access to honeypot trap URLs"""
    from models import TrapHit
    try:
        trap_hit = TrapHit(session_id=session.get('session_id'),
                           trap_type='hidden_url',
                           trap_element=request.path,
                           ip_address=geo_service.get_real_ip_advanced(request),
                           user_agent=request.headers.get('User-Agent'),
                           timestamp=datetime.utcnow())
        db.session.add(trap_hit)
        db.session.commit()
    except Exception as e:
        print(f"Error logging trap hit: {e}")
        db.session.rollback()

    # Return fake content to maintain deception
    return render_template(
        'simple_page.html',
        title="Access Denied",
        content="You do not have permission to access this resource.")


@app.errorhandler(404)
def page_not_found(e):
    """Custom 404 handler that logs attempts to access non-existent pages"""
    from models import PageView, ReconnaissanceEvent
    from services.reconnaissance import ReconnaissanceDetector
    
    try:
        ip_address = geo_service.get_real_ip_advanced(request)
        user_agent = request.headers.get('User-Agent', '')
        path = request.path
        
        page_view = PageView(session_id=session.get('session_id'),
                             path=path,
                             referrer=request.referrer,
                             user_agent=user_agent,
                             ip_address=ip_address,
                             timestamp=datetime.utcnow())
        db.session.add(page_view)
        
        detector = ReconnaissanceDetector()
        analysis = detector.analyze_path(path, user_agent)
        
        if analysis['is_suspicious'] and analysis['threat_score'] > 0:
            recon_event = ReconnaissanceEvent(
                session_id=session.get('session_id'),
                path=path,
                category=analysis['category'],
                threat_score=analysis['threat_score'],
                tool_detected=analysis['tool_detected'],
                matched_patterns=','.join(analysis['matched_patterns'][:5]),
                ip_address=ip_address,
                user_agent=user_agent,
                referrer=request.referrer,
                timestamp=datetime.utcnow()
            )
            db.session.add(recon_event)
        
        db.session.commit()
    except Exception as e:
        print(f"Error logging 404: {e}")
        db.session.rollback()

    return render_template('404.html'), 404


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=False)
