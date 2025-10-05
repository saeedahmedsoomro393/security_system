# Central Digital University Honeypot System

## Overview

This is a Flask-based honeypot security system designed to mimic a realistic Pakistani university student portal. The system is built for cybersecurity research and education, capturing and analyzing malicious login attempts and attack patterns while providing a believable university website experience. The application presents itself as "Central Digital University" with comprehensive student services, course management, and administrative interfaces to attract and engage potential attackers while collecting detailed telemetry data.

## User Preferences

Preferred communication style: Simple, everyday language.

## System Architecture

### Web Framework Architecture
The application uses Flask as the primary web framework with a traditional MVC pattern. Templates are organized using Jinja2 with a base template system that provides consistent navigation, styling, and telemetry hooks across all pages. The system implements Bootstrap 5 for responsive UI design and includes comprehensive breadcrumb navigation to enhance the realistic university portal experience.

### Database Design
The system uses SQLAlchemy ORM with a modular database configuration approach. Primary models capture honeypot telemetry:
- **PageView**: Tracks all page visits with session correlation, IP addresses, user agents, and timing data
- **LinkClick**: Captures detailed click behavior including source/destination paths, anchor text, and click locations
- **LoginAttempt**: Records authentication attempts with password hashing for security analysis
- **ReconnaissanceEvent**: Captures suspicious path access attempts with pattern matching, threat scoring, and tool detection

The database is designed to handle high-volume logging while maintaining query performance through strategic indexing on key fields (timestamp, IP address, category, threat score).

### Honeypot Strategy
The application implements multiple deception layers:
- **Content Authenticity**: Comprehensive university portal with 17+ interconnected pages including admissions, courses, library, helpdesk, and administrative sections
- **Behavioral Traps**: Hidden honeypot form fields in login and registration forms to detect automated attacks
- **Session Tracking**: UUID-based session correlation across all user interactions
- **Rich Content**: Fake university data including staff profiles, course catalogs, news articles, and student services

### Security and Telemetry
The system captures extensive behavioral data while maintaining security:
- Real IP detection through proxy header analysis
- Client-side JavaScript telemetry integration hooks
- Password hashing using SHA256 for attack pattern analysis
- Session-based tracking without storing sensitive real data
- Comprehensive user agent and timing analysis
- **Geolocation Intelligence**: Multi-provider IP geolocation with VPN/proxy detection
- **Interactive Threat Mapping**: Real-time visualization of attack origins on world map using Leaflet.js

### Template Architecture
The template system uses inheritance with a single base template containing:
- Consistent navigation with university branding
- Global telemetry collection points
- Bootstrap-based responsive design
- Hidden honeypot trap elements
- Breadcrumb navigation for enhanced believability

## External Dependencies

### Frontend Dependencies
- **Bootstrap 5**: Responsive CSS framework loaded via CDN for modern UI components
- **Bootstrap Icons**: Icon library for enhanced visual presentation
- **Leaflet.js 1.9.4**: Open-source interactive mapping library for geographic threat visualization
- **Leaflet MarkerCluster**: Plugin for clustering markers on the geolocation map
- **Custom CSS**: University-themed color scheme, cybersecurity dashboard styling, and honeypot trap styling

### Backend Dependencies
- **Flask**: Core web application framework
- **Flask-SQLAlchemy**: ORM for database operations and model definitions
- **Standard Python Libraries**: hashlib for password hashing, uuid for session management, datetime for timestamps

### Infrastructure Requirements
- **SESSION_SECRET**: Environment variable for Flask session security
- **DATABASE_URL**: Database connection string (configurable for different database backends)
- **Database Engine**: SQLAlchemy-compatible database with connection pooling configuration

The system is designed to be database-agnostic through SQLAlchemy, supporting PostgreSQL, MySQL, SQLite, and other compatible databases for flexible deployment scenarios.

## Staff Dashboard Features

### Enhanced Reconnaissance Intelligence System
The staff dashboard includes advanced reconnaissance detection capabilities to identify and analyze attacker scanning and enumeration activities:

- **12+ Attack Categories**: Comprehensive pattern detection for admin panels, config files, backups, API endpoints, Git exposure, PHP scripts, SQL injection, WordPress/CMS probing, exploits, directory traversal, and sensitive files
- **50+ Suspicious Path Patterns**: Regex-based detection of common attack tool signatures including:
  - Administrative interfaces (phpmyadmin, adminer, wp-admin)
  - Configuration files (config.php, web.config, .env)
  - Backup files (.sql, .zip, .tar.gz, database dumps)
  - Version control exposure (.git, .svn)
  - Common exploit targets and vulnerable scripts
- **Attack Tool Fingerprinting**: Automatic detection of popular scanners and pentesting tools:
  - SQLMap, Nikto, DirBuster, Gobuster, Burp Suite, WPScan
  - Nmap, Masscan, Metasploit framework
  - Common HTTP libraries (curl, wget, python-requests, go-http-client)
- **Threat Scoring System**: 0-10 scale threat scoring based on:
  - Attack category severity
  - Tool detection (automated scanners receive higher scores)
  - Pattern matching confidence
- **IP Threat Level Analysis**: Per-IP threat assessment based on reconnaissance history, attack frequency, and severity
- **Pattern Statistics**: Real-time analytics showing top attack categories, targeted paths, detected tools, and threat distribution
- **Auto-Refresh Dashboard**: Real-time metrics updating every 60 seconds including total events, 24h/7d activity, unique source IPs, critical threats, and average threat scores
- **Advanced Search & Filtering**: Client-side JavaScript filtering for instant reconnaissance event search and analysis

The reconnaissance system integrates with the 404 error handler to automatically analyze and categorize all suspicious path access attempts, providing security researchers with comprehensive attack pattern intelligence.

### Interactive Geolocation Visualization
The staff security operations center includes an advanced geolocation intelligence system:

- **Real-Time World Map**: Interactive Leaflet.js-powered map showing global distribution of attack sources
- **Color-Coded Threat Markers**: Visual representation of threat levels (green/yellow/orange/red)
- **Detailed IP Popups**: Click any marker to view comprehensive threat intelligence including:
  - IP address and geographic location (country, city)
  - Threat level and score
  - ISP and organization information
  - Attack statistics (login attempts, admin attempts, trap hits)
  - VPN/Proxy/Hosting detection flags
  - Last seen timestamp
- **Marker Clustering**: Automatic grouping of nearby threats for better performance
- **Auto-Refresh**: Map data updates every 30 seconds with latest threat intelligence
- **Geographic Statistics**: Dashboard metrics showing total countries, unique IPs, and high-risk zones

### API Endpoints
- `/admin`: Main threat intelligence dashboard with real-time attack metrics
- `/attack-logs`: Attack logs viewer showing login attempts, admin attempts, trap hits, and reconnaissance events (requires authentication)
- `/admin/reconnaissance`: Enhanced reconnaissance intelligence dashboard with pattern analysis and IP threat scoring (requires authentication)
- `/admin/geographic-data`: Main geolocation intelligence page (requires authentication)
- `/admin/api/geo-map-data`: JSON API endpoint returning geolocated IPs with coordinates and threat data (requires authentication, limit: 500 locations)
- `/admin/threat-intelligence`: Advanced threat analysis and intelligence feeds (requires authentication)

All administrative and security operations center endpoints require authentication via the `@require_admin` decorator, ensuring that sensitive threat intelligence data is protected from unauthorized access.

The integrated reconnaissance and geolocation systems work together to provide comprehensive attack pattern analysis, combining behavioral detection with geographic threat intelligence for cybersecurity research and attack attribution.