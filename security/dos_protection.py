import time
import threading
from collections import defaultdict, deque
from datetime import datetime, timedelta
from flask import request, jsonify, g
from functools import wraps
import ipaddress
try:
    from sklearn.ensemble import IsolationForest  # Optional dependency
except Exception:  # pragma: no cover
    IsolationForest = None

class DOSProtection:
    """DoS/DDoS Protection Module with rate limiting and IP blacklisting"""
    
    def __init__(self, db_session=None):
        self.db_session = db_session
        
        # Rate limiting configurations
        self.rate_limits = {
            'default': {'requests': 100, 'window': 300},  # 100 requests per 5 minutes
            'login': {'requests': 5, 'window': 300},      # 5 login attempts per 5 minutes
            'api': {'requests': 200, 'window': 300},      # 200 API calls per 5 minutes
        }
        
        # IP tracking
        self.ip_requests = defaultdict(lambda: defaultdict(deque))  # ip -> endpoint -> requests
        self.ip_totals = defaultdict(int)  # ip -> total requests count
        self.ip_last_seen = defaultdict(float)  # ip -> last request ts
        self.failed_logins = defaultdict(int)  # ip -> failed login count (short window)
        self.blocked_ips = set()
        self.suspicious_ips = defaultdict(int)
        self.endpoint_counters = defaultdict(int)  # endpoint signature -> count
        self.global_requests = deque()  # timestamps of recent requests for global RPS/RPM
        
        # Attack detection thresholds
        self.attack_thresholds = {
            'requests_per_second': 20,    # per-IP RPS
            'unique_endpoints': 10,       # per-IP unique endpoints quickly
            'failed_logins': 5,           # per-IP failed login threshold
            'global_rps': 200,            # overall RPS spike threshold
        }
        
        # Lock for thread safety
        self.lock = threading.Lock()

        # Cleanup thread
        self.cleanup_thread = threading.Thread(target=self._cleanup_old_requests, daemon=True)
        self.cleanup_thread.start()

        # ML anomaly detection (optional)
        self.iforest_model = None
        self.iforest_enabled = IsolationForest is not None
        self.iforest_threshold = -0.2  # scores < threshold are anomalies
        self.iforest_contamination = 0.05
        self.iforest_training_data = deque(maxlen=2000)
        self.iforest_last_train = 0.0
    
    def _cleanup_old_requests(self):
        """Background thread to clean up old request records"""
        while True:
            try:
                current_time = time.time()
                with self.lock:
                    # Trim global requests older than 5 minutes
                    while self.global_requests and current_time - self.global_requests[0] > 300:
                        self.global_requests.popleft()

                    for ip in list(self.ip_requests.keys()):
                        for endpoint in list(self.ip_requests[ip].keys()):
                            # Remove requests older than the longest window
                            while (self.ip_requests[ip][endpoint] and 
                                   current_time - self.ip_requests[ip][endpoint][0] > 300):
                                self.ip_requests[ip][endpoint].popleft()
                            
                            # Remove empty endpoint entries
                            if not self.ip_requests[ip][endpoint]:
                                del self.ip_requests[ip][endpoint]
                        
                        # Remove empty IP entries
                        if not self.ip_requests[ip]:
                            del self.ip_requests[ip]
                            self.ip_totals.pop(ip, None)
                            self.ip_last_seen.pop(ip, None)
                            self.failed_logins.pop(ip, None)

                    # Expire DB blacklists
                    if self.db_session:
                        try:
                            from app.models.database import BlacklistedIP
                            from datetime import datetime
                            now_dt = datetime.utcnow()
                            expired = self.db_session.query(BlacklistedIP).filter(
                                BlacklistedIP.is_active == True,  # noqa: E712
                                BlacklistedIP.expires_at != None,  # noqa: E711
                                BlacklistedIP.expires_at <= now_dt
                            ).all()
                            changed = False
                            for entry in expired:
                                entry.is_active = False
                                if entry.ip_address in self.blocked_ips:
                                    self.blocked_ips.discard(entry.ip_address)
                                changed = True
                            if changed:
                                self.db_session.commit()
                        except Exception:
                            try:
                                self.db_session.rollback()
                            except Exception:
                                pass
 
                time.sleep(60)  # Clean up every minute
            except Exception as e:
                print(f"Cleanup thread error: {e}")
                time.sleep(60)
    
    def _get_client_ip(self):
        """Get the real client IP address"""
        # Check for forwarded IP first
        forwarded_ips = request.headers.get('X-Forwarded-For')
        if forwarded_ips:
            return forwarded_ips.split(',')[0].strip()
        
        # Check for real IP header
        real_ip = request.headers.get('X-Real-IP')
        if real_ip:
            return real_ip
        
        # Fall back to remote address
        return request.remote_addr
    
    def _is_whitelisted(self, ip):
        """Check if IP is whitelisted (localhost, private networks)"""
        try:
            ip_obj = ipaddress.ip_address(ip)
            # Allow localhost and private networks
            return (ip_obj.is_loopback or 
                    ip_obj.is_private or 
                    str(ip) in ['127.0.0.1', '::1'])
        except ValueError:
            return False
    
    def _log_security_event(self, ip, attack_type, severity, description, action_taken):
        """Log security events to database"""
        if self.db_session:
            try:
                from app.models.database import SecurityLog
                log_entry = SecurityLog(
                    ip_address=ip,
                    attack_type=attack_type,
                    severity=severity,
                    description=description,
                    action_taken=action_taken
                )
                self.db_session.add(log_entry)
                self.db_session.commit()
            except Exception as e:
                # Ensure session can proceed next time
                try:
                    self.db_session.rollback()
                except Exception:
                    pass
                print(f"Failed to log security event: {e}")
    
    def _detect_attack_patterns(self, ip, endpoint):
        """Detect various attack patterns"""
        current_time = time.time()
        
        # Check requests per second
        recent_requests = [req_time for req_time in self.ip_requests[ip][endpoint] 
                          if current_time - req_time <= 1]
        if len(recent_requests) > self.attack_thresholds['requests_per_second']:
            return 'DOS_HIGH_FREQUENCY'
        
        # Check if accessing too many different endpoints
        unique_endpoints = len([ep for ep in self.ip_requests[ip] 
                               if any(current_time - req_time <= 10 
                                      for req_time in self.ip_requests[ip][ep])])
        if unique_endpoints > self.attack_thresholds['unique_endpoints']:
            return 'DOS_ENDPOINT_SCANNING'
 
        # Global RPS spike
        one_second = [t for t in self.global_requests if current_time - t <= 1]
        if len(one_second) > self.attack_thresholds['global_rps']:
            return 'DDOS_GLOBAL_RPS_SPIKE'

        return None
    
    def _block_ip(self, ip, reason, duration_minutes=60, override_whitelist=False):
        """Block an IP address"""
        if self._is_whitelisted(ip) and not override_whitelist:
            return False
        
        self.blocked_ips.add(ip)
        
        if self.db_session:
            try:
                from app.models.database import BlacklistedIP
                from datetime import datetime, timedelta
                now = datetime.utcnow()
                expires = now + timedelta(minutes=duration_minutes) if duration_minutes else None
                # Upsert by unique ip_address
                existing_any = self.db_session.query(BlacklistedIP).filter_by(ip_address=ip).first()
                if existing_any:
                    existing_any.reason = reason
                    existing_any.blocked_at = now
                    existing_any.expires_at = expires
                    existing_any.is_active = True
                else:
                    blacklist_entry = BlacklistedIP(
                        ip_address=ip,
                        reason=reason,
                        blocked_at=now,
                        expires_at=expires,
                        is_active=True
                    )
                    self.db_session.add(blacklist_entry)
                self.db_session.commit()
            except Exception as e:
                try:
                    self.db_session.rollback()
                except Exception:
                    pass
                print(f"Failed to add IP to blacklist: {e}")
        
        self._log_security_event(ip, 'IP_BLOCKED', 'HIGH', reason, 'IP_BLACKLISTED')
        return True
    
    def check_rate_limit(self, endpoint_type='default'):
        """Check if request should be rate limited"""
        ip = self._get_client_ip()
        is_whitelisted = self._is_whitelisted(ip)

        # Enforce block regardless of whitelist
        if ip in self.blocked_ips:
            return False
        
        endpoint = f"{request.method}:{request.endpoint or 'unknown'}"
        current_time = time.time()
        
        with self.lock:
            # Add current request
            self.ip_requests[ip][endpoint].append(current_time)
            self.global_requests.append(current_time)
            self.ip_totals[ip] += 1
            self.ip_last_seen[ip] = current_time
            self.endpoint_counters[endpoint] += 1

            # If whitelisted (e.g., localhost), record stats but skip enforcement
            if is_whitelisted:
                return True
            
            # Update ML model buffers and optionally block on anomaly
            try:
                if self.iforest_enabled:
                    feats = self._compute_ip_features(ip, current_time)
                    if feats is not None:
                        self.iforest_training_data.append(feats)
                        self._maybe_train_iforest()
                        score = self._iforest_score_features(feats)
                        if score is not None and score < self.iforest_threshold:
                            self._block_ip(ip, f"Anomalous traffic (IsolationForest score={score:.3f})")
                            return False
            except Exception as _e:
                # Fail open on ML issues
                pass
            
            # Get rate limit config
            limit_config = self.rate_limits.get(endpoint_type, self.rate_limits['default'])
            window_size = limit_config['window']
            max_requests = limit_config['requests']
            
            # Count requests in the current window
            window_start = current_time - window_size
            recent_requests = [req_time for req_time in self.ip_requests[ip][endpoint] 
                             if req_time >= window_start]
            
            # Check for attack patterns
            attack_type = self._detect_attack_patterns(ip, endpoint)
            if attack_type:
                self._block_ip(ip, f"Attack pattern detected: {attack_type}")
                return False
            
            # Check rate limit
            if len(recent_requests) > max_requests:
                self.suspicious_ips[ip] += 1
                
                # Block after multiple violations
                if self.suspicious_ips[ip] >= 3:
                    self._block_ip(ip, f"Rate limit exceeded multiple times: {len(recent_requests)}/{max_requests}")
                    return False
                
                self._log_security_event(ip, 'RATE_LIMIT_EXCEEDED', 'MEDIUM', 
                                       f"Rate limit exceeded: {len(recent_requests)}/{max_requests}", 
                                       'REQUEST_BLOCKED')
                return False
            
            return True
    
    def rate_limit_decorator(self, endpoint_type='default'):
        """Decorator for rate limiting Flask routes"""
        def decorator(f):
            @wraps(f)
            def decorated_function(*args, **kwargs):
                if not self.check_rate_limit(endpoint_type):
                    return jsonify({
                        'error': 'Rate limit exceeded',
                        'message': 'Too many requests. Please try again later.'
                    }), 429
                return f(*args, **kwargs)
            return decorated_function
        return decorator
    
    def get_security_stats(self):
        """Get compact security statistics for admin dashboard"""
        with self.lock:
            current_time = time.time()
            total_ips = len(self.ip_totals)
            # Prefer DB for blocked IPs to survive restarts
            blocked_ips = len(self.blocked_ips)
            if self.db_session:
                try:
                    from app.models.database import BlacklistedIP
                    active = self.db_session.query(BlacklistedIP).filter_by(is_active=True).all()
                    blocked_ips = len(active)
                    # Sync in-memory set from DB
                    self.blocked_ips = set([row.ip_address for row in active])
                except Exception:
                    # fall back to in-memory if DB read fails
                    pass
            suspicious_ips = len(self.suspicious_ips)
            requests_last_hour = sum(1 for t in self.global_requests if current_time - t <= 3600)
            rps = sum(1 for t in self.global_requests if current_time - t <= 1)
            rpm = sum(1 for t in self.global_requests if current_time - t <= 60)
            return {
                'total_tracked_ips': total_ips,
                'blocked_ips': blocked_ips,
                'suspicious_ips': suspicious_ips,
                'requests_last_hour': requests_last_hour,
                'rps': rps,
                'rpm': rpm
            }

    def get_detailed_stats(self, top_n: int = 10):
        """Detailed metrics for security dashboard tables and charts"""
        with self.lock:
            current_time = time.time()
            # Top offenders by total requests
            offenders = sorted([
                {
                    'ip': ip,
                    'total': total,
                    'last_seen': self.ip_last_seen.get(ip, 0),
                    'failed_logins': self.failed_logins.get(ip, 0),
                    'anomaly': self._iforest_score_features(self._compute_ip_features(ip, current_time)) if self.iforest_enabled else None
                }
                for ip, total in self.ip_totals.items()
            ], key=lambda x: x['total'], reverse=True)[:top_n]

            # Top endpoints
            endpoints = sorted([
                {'endpoint': ep, 'count': cnt}
                for ep, cnt in self.endpoint_counters.items()
            ], key=lambda x: x['count'], reverse=True)[:top_n]

            # Recent global timeline (last 5 minutes per second)
            # Build buckets of counts per second
            timeline = []
            for i in range(300, -1, -1):
                ts = int(current_time) - i
                count = sum(1 for t in self.global_requests if int(t) == ts)
                timeline.append({'t': ts, 'count': count})

            # Prefer DB active list for blocked listing
            blocked_list = list(self.blocked_ips)
            if self.db_session:
                try:
                    from app.models.database import BlacklistedIP
                    active = self.db_session.query(BlacklistedIP).filter_by(is_active=True).all()
                    blocked_list = [row.ip_address for row in active]
                except Exception:
                    pass

            return {
                'offenders': offenders,
                'endpoints': endpoints,
                'timeline': timeline,
                'rate_limits': self.rate_limits,
                'thresholds': self.attack_thresholds,
                'blocked_list': blocked_list,
                'ml': {
                    'enabled': self.iforest_enabled,
                    'threshold': self.iforest_threshold,
                    'contamination': self.iforest_contamination,
                    'trained': bool(self.iforest_model),
                    'samples': len(self.iforest_training_data),
                }
            }
    
    def unblock_ip(self, ip):
        """Manually unblock an IP address"""
        if ip in self.blocked_ips:
            self.blocked_ips.remove(ip)
            
            if self.db_session:
                try:
                    from app.models.database import BlacklistedIP
                    blacklist_entry = self.db_session.query(BlacklistedIP).filter_by(
                        ip_address=ip, is_active=True
                    ).first()
                    if blacklist_entry:
                        blacklist_entry.is_active = False
                        self.db_session.commit()
                except Exception as e:
                    print(f"Failed to update blacklist: {e}")
            
            self._log_security_event(ip, 'IP_UNBLOCKED', 'LOW', 'Manual unblock', 'IP_UNBLOCKED')
            return True
        return False

    def manual_block(self, ip: str, reason: str, duration_minutes: int = 60):
        return self._block_ip(ip, reason, duration_minutes, override_whitelist=True)

    def record_login_failure(self, ip: str):
        with self.lock:
            self.failed_logins[ip] += 1
            if self.failed_logins[ip] >= self.attack_thresholds['failed_logins']:
                self._block_ip(ip, 'Excessive failed logins')

    def update_config(self, rate_limits: dict | None = None, thresholds: dict | None = None):
        with self.lock:
            if rate_limits:
                self.rate_limits.update(rate_limits)
            if thresholds:
                # Extract ML configs if provided
                ml_enabled = thresholds.pop('iforest_enabled', None)
                ml_thresh = thresholds.pop('iforest_threshold', None)
                ml_contam = thresholds.pop('iforest_contamination', None)
                self.attack_thresholds.update(thresholds)
                if ml_enabled is not None and IsolationForest is not None:
                    self.iforest_enabled = bool(ml_enabled)
                if ml_thresh is not None:
                    try:
                        self.iforest_threshold = float(ml_thresh)
                    except Exception:
                        pass
                if ml_contam is not None:
                    try:
                        self.iforest_contamination = float(ml_contam)
                        # retrain with new contamination on next cycle
                        self.iforest_last_train = 0
                    except Exception:
                        pass
        return True

    # -------- ML helpers --------
    def _compute_ip_features(self, ip: str, now: float):
        if ip not in self.ip_requests:
            return None
        per_ep = self.ip_requests[ip]
        def count_in(window):
            c = 0
            for dq in per_ep.values():
                # deques are sorted by time appended
                for t in reversed(dq):
                    if now - t <= window:
                        c += 1
                    else:
                        break
            return c
        rps_1 = count_in(1.0)
        rps_10 = count_in(10.0)
        rpm_60 = count_in(60.0)
        total_300 = count_in(300.0)
        uniq_60 = len([1 for ep, dq in per_ep.items() if any(now - t <= 60.0 for t in dq)])
        failed = self.failed_logins.get(ip, 0)
        return [rps_1, rps_10, rpm_60, total_300, uniq_60, failed]

    def _maybe_train_iforest(self):
        if not self.iforest_enabled or IsolationForest is None:
            return
        now = time.time()
        if len(self.iforest_training_data) < 100:
            return
        if now - self.iforest_last_train < 30:  # retrain at most every 30s
            return
        try:
            model = IsolationForest(
                n_estimators=100,
                contamination=self.iforest_contamination,
                random_state=42,
                warm_start=False
            )
            # Fit on list of lists
            X = list(self.iforest_training_data)
            model.fit(X)
            self.iforest_model = model
            self.iforest_last_train = now
        except Exception as _e:
            # ignore training errors
            pass

    def _iforest_score_features(self, feats):
        if not self.iforest_enabled or self.iforest_model is None or feats is None:
            return None
        try:
            # score_samples: higher scores are less anomalous; convert to raw
            import numpy as np  # lightweight dep, part of sklearn deps; guard anyway
            arr = np.array([feats])
            score = float(self.iforest_model.score_samples(arr)[0])
            return score
        except Exception:
            return None

