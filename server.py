from flask import Flask, render_template, request, redirect, url_for, flash, jsonify, session
from flask_login import LoginManager, login_user, logout_user, login_required, current_user
from werkzeug.security import generate_password_hash
import os
from datetime import datetime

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

    # Security API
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
    
    # API routes for patient management
    @app.route('/api/patients', methods=['POST'])
    @login_required
    def create_patient():
        if current_user.role != 'admin':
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
            
            # Create patient record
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
                doctor_id=data.get('doctor_id')
            )
            db.session.add(patient)
            db.session.flush()  # Get patient ID
            
            # Register patient on blockchain
            blockchain_id = contract_manager.register_patient_on_blockchain(
                patient.id, user.email
            )
            
            if blockchain_id:
                patient.blockchain_patient_id = blockchain_id
                db.session.commit()
                return jsonify({'success': True, 'patient_id': patient.id})
            else:
                db.session.rollback()
                return jsonify({'error': 'Failed to register on blockchain'}), 500
                
        except Exception as e:
            db.session.rollback()
            return jsonify({'error': str(e)}), 500
    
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
            
            # Encrypt medical data
            encrypted_data = contract_manager.encrypt_medical_data(medical_data)
            
            # Add to blockchain
            record_id = contract_manager.add_medical_record(
                patient.blockchain_patient_id, 
                encrypted_data
            )
            
            if record_id:
                return jsonify({'success': True, 'record_id': record_id})
            else:
                return jsonify({'error': 'Failed to add record to blockchain'}), 500
                
        except Exception as e:
            return jsonify({'error': str(e)}), 500
    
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

