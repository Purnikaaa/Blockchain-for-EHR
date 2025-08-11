from flask import Flask, render_template, request, redirect, url_for, flash, jsonify, session
from flask_login import LoginManager, login_user, logout_user, login_required, current_user
from werkzeug.security import generate_password_hash
import os
from datetime import datetime
import requests

# Import our modules
from app.models import db, User, Doctor, Patient, SecurityLog, BlacklistedIP
from app.blockchain import ContractManager
from security import DOSProtection

def create_app():
    app = Flask(__name__, template_folder='app/templates', static_folder='app/static')
    
    # Configuration
    app.config['SECRET_KEY'] = os.getenv('SECRET_KEY', 'dev-key-change-in-production')
    app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///patient_management.db'
    app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
    
    # Initialize extensions
    db.init_app(app)
    
    # Flask-Login setup
    login_manager = LoginManager()
    login_manager.init_app(app)
    login_manager.login_view = 'login'
    login_manager.login_message = 'Please log in to access this page.'
    
    @login_manager.user_loader
    def load_user(user_id):
        return User.query.get(int(user_id))
    
    # Initialize DoS protection
    dos_protection = DOSProtection()
    
    # Initialize blockchain contract manager
    contract_manager = ContractManager()
    
    # Make objects available to templates and routes
    app.dos_protection = dos_protection
    app.contract_manager = contract_manager
    
    @app.before_request
    def before_request():
        # Update DoS protection with database session
        dos_protection.db_session = db.session
        
        # Apply DoS protection to all routes except static files
        if not request.endpoint or not request.endpoint.startswith('static'):
            endpoint_type = 'default'
            if request.endpoint and 'login' in request.endpoint:
                endpoint_type = 'login'
            elif request.endpoint and 'api' in request.endpoint:
                endpoint_type = 'api'
            
            if not dos_protection.check_rate_limit(endpoint_type):
                return jsonify({'error': 'Rate limit exceeded'}), 429
    
    # Authentication routes
    @app.route('/login', methods=['GET', 'POST'])
    def login():
        if request.method == 'POST':
            username = request.form['username']
            password = request.form['password']
            
            user = User.query.filter_by(username=username).first()
            
            if user and user.check_password(password):
                login_user(user)
                
                # Redirect based on user role
                if user.role == 'admin':
                    return redirect(url_for('admin_dashboard'))
                elif user.role == 'doctor':
                    return redirect(url_for('doctor_dashboard'))
                elif user.role == 'patient':
                    return redirect(url_for('patient_dashboard'))
            else:
                flash('Invalid username or password')
                # record failed login for DDoS/bruteforce detection
                try:
                    dos_protection.record_login_failure(dos_protection._get_client_ip())
                except Exception:
                    pass
        
        return render_template('login.html')
    
    @app.route('/logout')
    @login_required
    def logout():
        logout_user()
        return redirect(url_for('login'))
    
    # Admin routes
    @app.route('/admin')
    @login_required
    def admin_dashboard():
        if current_user.role != 'admin':
            flash('Access denied')
            return redirect(url_for('login'))
        
        # Get statistics
        total_patients = Patient.query.count()
        total_doctors = Doctor.query.count()
        recent_logs = SecurityLog.query.order_by(SecurityLog.timestamp.desc()).limit(10).all()
        security_stats = dos_protection.get_security_stats()
        
        return render_template('admin/dashboard.html', 
                             total_patients=total_patients,
                             total_doctors=total_doctors,
                             recent_logs=recent_logs,
                             security_stats=security_stats)
    
    @app.route('/admin/patients')
    @login_required
    def admin_patients():
        if current_user.role != 'admin':
            flash('Access denied')
            return redirect(url_for('login'))
        
        patients = Patient.query.all()
        doctors = Doctor.query.all()
        return render_template('admin/patients.html', patients=patients, doctors=doctors)
    
    @app.route('/admin/doctors')
    @login_required
    def admin_doctors():
        if current_user.role != 'admin':
            flash('Access denied')
            return redirect(url_for('login'))
        
        doctors = Doctor.query.all()
        return render_template('admin/doctors.html', doctors=doctors)
    
    @app.route('/admin/security')
    @login_required
    def admin_security():
        if current_user.role != 'admin':
            flash('Access denied')
            return redirect(url_for('login'))
        
        logs = SecurityLog.query.order_by(SecurityLog.timestamp.desc()).limit(50).all()
        blocked_ips = BlacklistedIP.query.filter_by(is_active=True).all()
        
        return render_template('admin/security.html', logs=logs, blocked_ips=blocked_ips)

    # Chatbot API (Gemini proxy)
    @app.route('/api/chat', methods=['POST'])
    @login_required
    def chatbot_api():
        try:
            payload = request.json or {}
            user_message = payload.get('message', '').strip()
            if not user_message:
                return jsonify({'error': 'Empty message'}), 400

            # Build dynamic system context from app state
            total_patients = Patient.query.count()
            total_doctors = Doctor.query.count()
            security_summary = app.dos_protection.get_security_stats()
            contract_addr = app.contract_manager.contract_address
            # Sample data snapshot
            sample_doctors = Doctor.query.limit(5).all()
            sample_patients = Patient.query.limit(5).all()
            doctor_names = ', '.join([f"{d.full_name} ({d.specialization})" for d in sample_doctors]) or 'none'
            patient_names = ', '.join([p.full_name for p in sample_patients]) or 'none'
            endpoints = [
                'POST /api/patients',
                'POST /api/doctors',
                'POST /api/medical-records',
                'GET  /api/medical-records/<patient_id>',
                'GET  /api/security/stats',
                'POST /api/security/block-ip',
                'POST /api/security/unblock-ip/<ip>',
                'PUT  /api/security/config'
            ]
            system_context = (
                "You are the integrated assistant for the Patient Management System. "
                "Answer in plain text (no markdown styling, no **, no code fences). "
                "Keep answers concise and actionable. If user asks for actions, describe steps or relevant API endpoints.\n" \
                f"Facts: patients={total_patients}, doctors={total_doctors}, contract={contract_addr}.\n" \
                f"Security summary: {security_summary}.\n" \
                f"Key endpoints: {', '.join(endpoints)}.\n" \
                f"Sample doctors: {doctor_names}. Sample patients: {patient_names}.\n" \
                "Medical data is on blockchain; non-medical is in SQLite. Roles: admin, doctor, patient.\n"
            )

            api_key = os.getenv('GEMINI_API_KEY') or 'AIzaSyC6_lDCjkPlCZQgkZRLfPWSlUYQ_EUc3Ek'
            url = 'https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:generateContent'
            headers = {
                'Content-Type': 'application/json',
                'X-goog-api-key': api_key
            }
            # Send a single contents entry to avoid 400 errors
            prompt_text = system_context + "User: " + user_message
            body = { 'contents': [ { 'parts': [ { 'text': prompt_text } ] } ] }
            resp = requests.post(url, headers=headers, json=body, timeout=30)
            if resp.status_code != 200:
                return jsonify({'error': f'Gemini error {resp.status_code}', 'details': resp.text[:500]}), 502
            data = resp.json()
            # Extract text
            text = ''
            try:
                candidates = data.get('candidates', [])
                if candidates:
                    parts = candidates[0].get('content', {}).get('parts', [])
                    if parts:
                        text = parts[0].get('text', '')
            except Exception:
                text = ''
            # Sanitize: remove bold markers and excessive formatting
            if text:
                text = text.replace('**', '')
                text = text.replace('```', '')
            return jsonify({'reply': text or 'Sorry, I could not generate a response.'})
        except Exception as e:
            return jsonify({'error': str(e)}), 500

    # Security admin APIs
    @app.route('/api/security/stats', methods=['GET'])
    @login_required
    def api_security_stats():
        if current_user.role != 'admin':
            return jsonify({'error': 'Access denied'}), 403
        details = dos_protection.get_detailed_stats()
        # include current thresholds explicitly for UI prefill
        details['thresholds'] = dos_protection.attack_thresholds
        return jsonify({'summary': dos_protection.get_security_stats(), 'details': details})

    @app.route('/api/security/block-ip', methods=['POST'])
    @login_required
    def api_block_ip():
        if current_user.role != 'admin':
            return jsonify({'error': 'Access denied'}), 403
        data = request.json or {}
        ip = data.get('ip')
        reason = data.get('reason', 'Manual block by admin')
        duration = int(data.get('duration', 60))
        if not ip:
            return jsonify({'error': 'Missing ip'}), 400
        success = dos_protection.manual_block(ip, reason, duration)
        if success:
            return jsonify({'success': True})
        return jsonify({'error': 'Failed to block IP (possibly whitelisted)'}), 400

    @app.route('/api/security/unblock-ip/<ip_address>', methods=['POST'])
    @login_required
    def api_unblock_ip(ip_address):
        if current_user.role != 'admin':
            return jsonify({'error': 'Access denied'}), 403
        try:
            unblocked = dos_protection.unblock_ip(ip_address)
            if unblocked:
                return jsonify({'success': True})
            return jsonify({'error': 'IP not in blocklist'}), 404
        except Exception as e:
            return jsonify({'error': str(e)}), 500

    @app.route('/api/security/config', methods=['PUT'])
    @login_required
    def api_security_config():
        if current_user.role != 'admin':
            return jsonify({'error': 'Access denied'}), 403
        data = request.json or {}
        rl = data.get('rate_limits')
        th = data.get('thresholds')
        dos_protection.update_config(rl, th)
        return jsonify({'success': True, 'rate_limits': dos_protection.rate_limits, 'thresholds': dos_protection.attack_thresholds})

    # API routes for patient management
    @app.route('/api/patients', methods=['POST'])
    @login_required
    def create_patient():
        if current_user.role not in ['admin', 'doctor']:
            return jsonify({'error': 'Access denied'}), 403
        
        data = request.json
        
        try:
            # Create user account
            user = User(
                username=data['username'],
                email=data['email'],
                role='patient'
            )
            user.set_password(data['password'])
            db.session.add(user)
            db.session.flush()  # Get user ID
            
            # Determine doctor assignment
            assigned_doctor_id = data.get('doctor_id')
            if current_user.role == 'doctor':
                doc = Doctor.query.filter_by(user_id=current_user.id).first()
                assigned_doctor_id = doc.id if doc else None

            patient = Patient(
                user_id=user.id,
                first_name=data['first_name'],
                last_name=data['last_name'],
                date_of_birth=datetime.strptime(data['date_of_birth'], '%Y-%m-%d').date(),
                gender=data['gender'],
                phone=data.get('phone'),
                address=data.get('address'),
                emergency_contact=data.get('emergency_contact'),
                emergency_phone=data.get('emergency_phone'),
                doctor_id=assigned_doctor_id
            )
            db.session.add(patient)
            db.session.flush()  # Get patient ID
            
            # Register patient on blockchain
            blockchain_id = contract_manager.register_patient_on_blockchain(patient.id, user.email)
            
            if blockchain_id:
                patient.blockchain_patient_id = blockchain_id
                db.session.commit()
                return jsonify({'success': True, 'patient_id': patient.id})
            else:
                db.session.rollback()
                return jsonify({'error': 'Failed to register on blockchain'}), 500
                
        except Exception as e:
            db.session.rollback()
            return jsonify({'error': f'Blockchain error: {e}'}), 500
    
    @app.route('/api/doctors', methods=['POST'])
    @login_required
    def create_doctor():
        if current_user.role != 'admin':
            return jsonify({'error': 'Access denied'}), 403
        
        data = request.json
        
        try:
            # Create user account
            user = User(
                username=data['username'],
                email=data['email'],
                role='doctor'
            )
            user.set_password(data['password'])
            db.session.add(user)
            db.session.flush()
            
            # Create doctor record
            doctor = Doctor(
                user_id=user.id,
                first_name=data['first_name'],
                last_name=data['last_name'],
                specialization=data['specialization'],
                license_number=data['license_number'],
                phone=data.get('phone'),
                address=data.get('address')
            )
            db.session.add(doctor)
            db.session.commit()
            
            return jsonify({'success': True, 'doctor_id': doctor.id})
            
        except Exception as e:
            db.session.rollback()
            return jsonify({'error': str(e)}), 500

    @app.route('/api/doctors/<int:doctor_id>', methods=['GET'])
    @login_required
    def get_doctor(doctor_id: int):
        if current_user.role != 'admin':
            return jsonify({'error': 'Access denied'}), 403
        try:
            doctor = Doctor.query.get(doctor_id)
            if not doctor:
                return jsonify({'error': 'Doctor not found'}), 404
            user = User.query.get(doctor.user_id)
            patients = Patient.query.filter_by(doctor_id=doctor.id).all()
            return jsonify({
                'id': doctor.id,
                'user_id': doctor.user_id,
                'username': user.username if user else None,
                'email': user.email if user else None,
                'first_name': doctor.first_name,
                'last_name': doctor.last_name,
                'full_name': doctor.full_name,
                'specialization': doctor.specialization,
                'license_number': doctor.license_number,
                'phone': doctor.phone,
                'address': doctor.address,
                'patient_count': len(patients),
                'patients': [
                    {
                        'id': p.id,
                        'name': p.full_name,
                        'gender': p.gender,
                        'age': p.age
                    } for p in patients
                ]
            })
        except Exception as e:
            return jsonify({'error': str(e)}), 500

    @app.route('/api/doctors/<int:doctor_id>', methods=['PUT'])
    @login_required
    def update_doctor(doctor_id: int):
        if current_user.role != 'admin':
            return jsonify({'error': 'Access denied'}), 403
        data = request.json or {}
        try:
            doctor = Doctor.query.get(doctor_id)
            if not doctor:
                return jsonify({'error': 'Doctor not found'}), 404
            user = User.query.get(doctor.user_id)

            # Optional: username/email update with uniqueness checks
            new_username = data.get('username')
            new_email = data.get('email')
            if new_username and new_username != user.username:
                if User.query.filter(User.username == new_username, User.id != user.id).first():
                    return jsonify({'error': 'Username already in use'}), 400
                user.username = new_username
            if new_email and new_email != user.email:
                if User.query.filter(User.email == new_email, User.id != user.id).first():
                    return jsonify({'error': 'Email already in use'}), 400
                user.email = new_email

            # Optional password update
            new_password = data.get('password')
            if new_password:
                user.set_password(new_password)

            # Doctor fields with license uniqueness
            if 'license_number' in data and data['license_number'] != doctor.license_number:
                if Doctor.query.filter(Doctor.license_number == data['license_number'], Doctor.id != doctor.id).first():
                    return jsonify({'error': 'License number already in use'}), 400
                doctor.license_number = data['license_number']

            for key in ['first_name', 'last_name', 'specialization', 'phone', 'address']:
                if key in data and data[key] is not None:
                    setattr(doctor, key, data[key])

            db.session.commit()
            return jsonify({'success': True})
        except Exception as e:
            db.session.rollback()
            return jsonify({'error': str(e)}), 500
    
    @app.route('/api/medical-records', methods=['POST'])
    @login_required
    def add_medical_record():
        if current_user.role not in ['admin', 'doctor']:
            return jsonify({'error': 'Access denied'}), 403
        
        data = request.json
        patient_id = data['patient_id']
        medical_data = data['medical_data']
        
        try:
            patient = Patient.query.get(patient_id)
            if not patient:
                return jsonify({'error': 'Patient not found'}), 404
            
            if not patient.blockchain_patient_id:
                return jsonify({'error': 'Patient not registered on blockchain'}), 400

            # Ensure patient is registered on the currently loaded contract (handles redeploys)
            try:
                registered = contract_manager.is_patient_registered(patient.blockchain_patient_id)
            except Exception:
                registered = False
            if not registered:
                # Attempt re-registration using deterministic ID
                try:
                    user = User.query.get(patient.user_id)
                    reg_id = contract_manager.register_patient_on_blockchain(patient.id, user.email)
                    if reg_id:
                        patient.blockchain_patient_id = reg_id
                        db.session.commit()
                    else:
                        return jsonify({'error': 'Failed to (re)register patient on blockchain'}), 500
                except Exception as e:
                    db.session.rollback()
                    return jsonify({'error': f'Blockchain registration error: {e}'}), 500
            
            # Encrypt medical data
            encrypted_data = contract_manager.encrypt_medical_data(medical_data)
            
            # Add to blockchain
            record_id = contract_manager.add_medical_record(patient.blockchain_patient_id, encrypted_data)
            
            if record_id:
                return jsonify({'success': True, 'record_id': record_id})
            else:
                return jsonify({'error': 'Failed to add record to blockchain'}), 500
                
        except Exception as e:
            return jsonify({'error': f'Blockchain error: {e}'}), 500
    
    @app.route('/api/medical-records/<patient_id>')
    @login_required
    def get_medical_records(patient_id):
        try:
            patient = Patient.query.get(patient_id)
            if not patient:
                return jsonify({'error': 'Patient not found'}), 404
            
            # Check access permissions
            if current_user.role == 'patient' and patient.user_id != current_user.id:
                return jsonify({'error': 'Access denied'}), 403
            elif current_user.role == 'doctor':
                doctor = Doctor.query.filter_by(user_id=current_user.id).first()
                if doctor and patient.doctor_id != doctor.id:
                    return jsonify({'error': 'Access denied'}), 403
            
            if not patient.blockchain_patient_id:
                return jsonify({'records': []})

            # Ensure patient is registered on the currently loaded contract (handles redeploys)
            try:
                registered = contract_manager.is_patient_registered(patient.blockchain_patient_id)
            except Exception:
                registered = False
            if not registered:
                try:
                    user = User.query.get(patient.user_id)
                    reg_id = contract_manager.register_patient_on_blockchain(patient.id, user.email)
                    if reg_id:
                        patient.blockchain_patient_id = reg_id
                        db.session.commit()
                    else:
                        return jsonify({'records': []})
                except Exception:
                    db.session.rollback()
                    return jsonify({'records': []})
            
            # Get records from blockchain
            record_ids = contract_manager.get_patient_records(patient.blockchain_patient_id)
            records = []
            
            for record_id in record_ids:
                record = contract_manager.get_medical_record(record_id)
                if record:
                    # Decrypt data for authorized users
                    decrypted_data = contract_manager.decrypt_medical_data(record['encrypted_data'])
                    record['medical_data'] = decrypted_data
                    records.append(record)
            
            return jsonify({'records': records})
            
        except Exception as e:
            return jsonify({'error': str(e)}), 500
    
    # Doctor routes
    @app.route('/doctor')
    @login_required
    def doctor_dashboard():
        if current_user.role != 'doctor':
            flash('Access denied')
            return redirect(url_for('login'))
        
        doctor = Doctor.query.filter_by(user_id=current_user.id).first()
        if not doctor:
            flash('Doctor profile not found')
            return redirect(url_for('login'))
        
        patients = Patient.query.filter_by(doctor_id=doctor.id).all()
        return render_template('doctor/dashboard.html', doctor=doctor, patients=patients, datetime=datetime)
    
    # Patient routes
    @app.route('/patient')
    @login_required
    def patient_dashboard():
        if current_user.role != 'patient':
            flash('Access denied')
            return redirect(url_for('login'))
        
        patient = Patient.query.filter_by(user_id=current_user.id).first()
        if not patient:
            flash('Patient profile not found')
            return redirect(url_for('login'))
        
        return render_template('patient/dashboard.html', patient=patient)
    
    # Home route
    @app.route('/')
    def index():
        if current_user.is_authenticated:
            if current_user.role == 'admin':
                return redirect(url_for('admin_dashboard'))
            elif current_user.role == 'doctor':
                return redirect(url_for('doctor_dashboard'))
            elif current_user.role == 'patient':
                return redirect(url_for('patient_dashboard'))
        return redirect(url_for('login'))
    
    return app

def init_database(app):
    """Initialize database with default admin user"""
    with app.app_context():
        db.create_all()
        
        # Create default admin user
        admin = User.query.filter_by(username='admin').first()
        if not admin:
            admin = User(
                username='admin',
                email='admin@example.com',
                role='admin'
            )
            admin.set_password('admin123')
            db.session.add(admin)
            db.session.commit()
            print("Default admin user created: username='admin', password='admin123'")

if __name__ == '__main__':
    app = create_app()
    init_database(app)
    app.run(debug=True, host='0.0.0.0', port=5000)

