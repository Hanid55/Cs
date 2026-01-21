"""
Core services for Firewall Gateway
Main file processing and decision engine
"""

import os
import uuid
import hashlib
import logging
from pathlib import Path
from typing import Dict, Optional, Tuple
from datetime import datetime, timedelta
from django.conf import settings
from django.utils import timezone

logger = logging.getLogger('firewall')


def get_file_hash(file_path: str) -> str:
    """Calculate SHA-256 hash of file"""
    sha256 = hashlib.sha256()
    with open(file_path, 'rb') as f:
        for chunk in iter(lambda: f.read(8192), b''):
            sha256.update(chunk)
    return sha256.hexdigest()


def get_mime_type(file_path: str) -> str:
    """Detect MIME type using python-magic"""
    try:
        import magic
        return magic.from_file(file_path, mime=True)
    except ImportError:
        logger.warning("python-magic not available, using extension-based detection")
        return guess_mime_from_extension(file_path)
    except Exception as e:
        logger.error(f"MIME detection error: {e}")
        return "application/octet-stream"


def guess_mime_from_extension(file_path: str) -> str:
    """Fallback MIME type detection based on extension"""
    ext = Path(file_path).suffix.lower()
    mime_map = {
        '.png': 'image/png',
        '.jpg': 'image/jpeg',
        '.jpeg': 'image/jpeg',
        '.gif': 'image/gif',
        '.pdf': 'application/pdf',
        '.zip': 'application/zip',
        '.txt': 'text/plain',
        '.html': 'text/html',
        '.js': 'application/javascript',
        '.json': 'application/json',
        '.doc': 'application/msword',
        '.docx': 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
    }
    return mime_map.get(ext, 'application/octet-stream')


class DecisionEngine:
    """
    Makes decisions about file handling based on scan results and policy
    """
    
    DECISION_ALLOW = 'allow'
    DECISION_SANITIZE = 'sanitize'
    DECISION_QUARANTINE = 'quarantine'
    DECISION_BLOCK = 'block'
    DECISION_MANUAL_REVIEW = 'manual_review'
    
    def __init__(self, policy: Dict):
        self.policy = policy
    
    def decide(self, scan_results: Dict, can_sanitize: bool = False) -> Tuple[str, str]:
        """
        Make a decision based on scan results
        
        Args:
            scan_results: Results from scanner pipeline
            can_sanitize: Whether the file type can be sanitized
            
        Returns:
            Tuple of (decision, reason)
        """
        risk_score = scan_results.get('total_risk_score', 0.0)
        max_severity = scan_results.get('max_severity', 'clean')
        decision_mode = self.policy.get('decision_mode', 'auto')
        
        block_threshold = self.policy.get('auto_block_threshold', 0.8)
        sanitize_threshold = self.policy.get('auto_sanitize_threshold', 0.4)
        
        logger.info(f"Decision engine: risk={risk_score:.2f}, severity={max_severity}, mode={decision_mode}")
        
        # Critical severity always blocks
        if max_severity == 'critical':
            return self.DECISION_BLOCK, "Critical security threat detected"
        
        # In manual mode, high-risk files go to review
        if decision_mode == 'manual':
            if risk_score >= sanitize_threshold:
                return self.DECISION_MANUAL_REVIEW, f"Manual review required (risk: {risk_score:.2f})"
        
        # In hybrid mode, very high-risk files go to review
        if decision_mode == 'hybrid':
            if risk_score >= block_threshold:
                return self.DECISION_MANUAL_REVIEW, f"High-risk file requires manual review"
        
        # Automatic decisions
        
        # High and Medium risk handling
        # If file can be sanitized, prefer sanitization over blocking/quarantine
        # Logic: Prioritize Sanitization > Blocking > Quarantine
        if risk_score >= sanitize_threshold:
            # 1. Try to sanitize first (even if risk is high)
            if can_sanitize and self.policy.get('enable_sanitization', True):
                return self.DECISION_SANITIZE, f"Risk score ({risk_score:.2f}) requires sanitization"
            
            # 2. If can't sanitize and risk is critical, Block
            if risk_score >= block_threshold:
                return self.DECISION_BLOCK, f"Risk score ({risk_score:.2f}) exceeds block threshold ({block_threshold})"
            
            # 3. If can't sanitize but risk is medium-high (below block), Quarantine
            return self.DECISION_QUARANTINE, f"Risk score ({risk_score:.2f}) high but file cannot be sanitized"
        
        # Low risk - allow
        return self.DECISION_ALLOW, "File passed security checks"


class FileProcessor:
    """
    Main file processing service
    Orchestrates the entire file scanning and decision workflow
    """
    
    def __init__(self):
        self.upload_dir = Path(settings.UPLOAD_DIR)
        self.quarantine_dir = Path(settings.QUARANTINE_DIR)
        self.sanitized_dir = Path(settings.SANITIZED_DIR)
        self.temp_dir = Path(settings.TEMP_DIR)
        
        # Ensure directories exist
        for d in [self.upload_dir, self.quarantine_dir, self.sanitized_dir, self.temp_dir]:
            d.mkdir(parents=True, exist_ok=True)
    
    def get_active_policy(self) -> Dict:
        """Get the currently active security policy"""
        from policy.models import SecurityPolicy
        
        try:
            policy = SecurityPolicy.objects.filter(is_active=True).first()
            if policy:
                return policy.to_dict()
        except Exception as e:
            logger.warning(f"Could not load policy from DB: {e}")
        
        # Fall back to default settings
        return settings.DEFAULT_SECURITY_POLICY
    
    def process_upload(self, uploaded_file, session_id: str = '', 
                       client_ip: str = '', user_agent: str = '') -> Dict:
        """
        Process an uploaded file through the entire pipeline
        
        Args:
            uploaded_file: Django UploadedFile object
            session_id: Session identifier for tracking
            client_ip: Client IP address
            user_agent: Client user agent
            
        Returns:
            Dict with processing results
        """
        from core.models import FileUpload, ScanResult, SessionActivity
        from scanner.pipeline import ScannerPipeline
        from sanitizer.engine import SanitizationEngine
        from audit.models import AuditLog
        
        # Get active policy
        policy = self.get_active_policy()
        
        # Generate unique filename for storage
        original_filename = uploaded_file.name
        original_ext = Path(original_filename).suffix.lower()
        storage_filename = f"{uuid.uuid4()}{original_ext}"
        storage_path = self.temp_dir / storage_filename
        
        # Save uploaded file to temp
        try:
            with open(storage_path, 'wb+') as dest:
                for chunk in uploaded_file.chunks():
                    dest.write(chunk)
        except Exception as e:
            logger.error(f"Error saving upload: {e}")
            return {'error': 'Failed to save uploaded file', 'status': 'error'}
        
        # Get file information
        file_size = os.path.getsize(storage_path)
        file_hash = get_file_hash(str(storage_path))
        detected_mime = get_mime_type(str(storage_path))
        
        # Create FileUpload record
        file_upload = FileUpload.objects.create(
            original_filename=original_filename,
            original_extension=original_ext.strip('.'),
            original_size=file_size,
            original_hash=file_hash,
            detected_mime_type=detected_mime,
            storage_path=str(storage_path),
            status=FileUpload.Status.SCANNING,
            session_id=session_id,
            client_ip=client_ip,
            user_agent=user_agent,
            scan_started_at=timezone.now()
        )
        
        # Log upload event
        AuditLog.objects.create(
            event_type=AuditLog.EventType.FILE_UPLOAD,
            message=f"File uploaded: {original_filename}",
            file_upload_id=file_upload.id,
            session_id=session_id,
            client_ip=client_ip,
            user_agent=user_agent,
            metadata={'size': file_size, 'hash': file_hash, 'mime': detected_mime}
        )
        
        # Check rate limiting
        rate_limit_result = self._check_rate_limit(session_id, client_ip, policy)
        if rate_limit_result:
            file_upload.status = FileUpload.Status.BLOCKED
            file_upload.decision = 'blocked'
            file_upload.decision_reason = rate_limit_result
            file_upload.decided_by = 'auto'
            file_upload.decided_at = timezone.now()
            file_upload.save()
            
            AuditLog.objects.create(
                event_type=AuditLog.EventType.RATE_LIMIT_HIT,
                severity=AuditLog.Severity.WARNING,
                message=rate_limit_result,
                file_upload_id=file_upload.id,
                session_id=session_id,
                client_ip=client_ip
            )
            
            # Move to quarantine
            self._move_file(storage_path, self.quarantine_dir / storage_filename)
            
            return {
                'status': 'blocked',
                'file_id': str(file_upload.id),
                'reason': rate_limit_result,
                'risk_score': 1.0
            }
        
        # Run scanner pipeline
        file_info = {
            'original_filename': original_filename,
            'original_extension': original_ext,
            'original_size': file_size,
            'original_hash': file_hash,
            'detected_mime_type': detected_mime,
        }
        
        pipeline = ScannerPipeline(policy)
        scan_results = pipeline.scan(str(storage_path), file_info)
        
        # Save scan results
        for result in scan_results.get('results', []):
            ScanResult.objects.create(
                file_upload=file_upload,
                scanner_type=result['scanner_type'],
                severity=result['severity'],
                risk_contribution=result['risk_contribution'],
                findings=result['findings'],
                summary=result['summary'],
                scan_duration_ms=result['scan_duration_ms'],
                scanner_version=result.get('scanner_version', '1.0'),
                completed_at=timezone.now()
            )
        
        # Update file upload with scan results
        file_upload.risk_score = scan_results['total_risk_score']
        file_upload.scan_completed_at = timezone.now()
        
        # Make decision
        sanitization_engine = SanitizationEngine(policy, str(self.sanitized_dir))
        can_sanitize = sanitization_engine.can_sanitize(original_ext)
        
        decision_engine = DecisionEngine(policy)
        decision, reason = decision_engine.decide(scan_results, can_sanitize)
        
        # Execute decision
        if decision == DecisionEngine.DECISION_ALLOW:
            file_upload.status = FileUpload.Status.ALLOWED
            # Move to uploads directory
            final_path = self.upload_dir / storage_filename
            self._move_file(storage_path, final_path)
            file_upload.storage_path = str(final_path)
            
            AuditLog.objects.create(
                event_type=AuditLog.EventType.FILE_ALLOWED,
                message=f"File allowed: {original_filename}",
                file_upload_id=file_upload.id,
                session_id=session_id,
                metadata={'risk_score': scan_results['total_risk_score']}
            )
        
        elif decision == DecisionEngine.DECISION_SANITIZE:
            # Perform sanitization
            sanit_result = sanitization_engine.sanitize(str(storage_path), original_filename)
            
            if sanit_result.success:
                file_upload.status = FileUpload.Status.SANITIZED
                file_upload.sanitized_path = sanit_result.output_path
                reason += f" - Sanitized: {', '.join(sanit_result.changes_made[:3])}"
                
                # Keep original in quarantine for audit
                quarantine_path = self.quarantine_dir / f"original_{storage_filename}"
                self._move_file(storage_path, quarantine_path)
                file_upload.storage_path = str(quarantine_path)
                
                AuditLog.objects.create(
                    event_type=AuditLog.EventType.FILE_SANITIZED,
                    message=f"File sanitized: {original_filename}",
                    file_upload_id=file_upload.id,
                    session_id=session_id,
                    metadata={
                        'changes': sanit_result.changes_made,
                        'original_size': sanit_result.original_size,
                        'sanitized_size': sanit_result.sanitized_size
                    }
                )
            else:
                # Sanitization failed, quarantine
                file_upload.status = FileUpload.Status.QUARANTINED
                decision = DecisionEngine.DECISION_QUARANTINE
                reason = f"Sanitization failed: {sanit_result.error}"
                quarantine_path = self.quarantine_dir / storage_filename
                self._move_file(storage_path, quarantine_path)
                file_upload.storage_path = str(quarantine_path)
        
        elif decision == DecisionEngine.DECISION_QUARANTINE:
            file_upload.status = FileUpload.Status.QUARANTINED
            quarantine_path = self.quarantine_dir / storage_filename
            self._move_file(storage_path, quarantine_path)
            file_upload.storage_path = str(quarantine_path)
            
            AuditLog.objects.create(
                event_type=AuditLog.EventType.FILE_QUARANTINED,
                severity=AuditLog.Severity.WARNING,
                message=f"File quarantined: {original_filename}",
                file_upload_id=file_upload.id,
                session_id=session_id,
                metadata={'reason': reason, 'risk_score': scan_results['total_risk_score']}
            )
        
        elif decision == DecisionEngine.DECISION_BLOCK:
            file_upload.status = FileUpload.Status.BLOCKED
            # Move to quarantine for investigation
            quarantine_path = self.quarantine_dir / storage_filename
            self._move_file(storage_path, quarantine_path)
            file_upload.storage_path = str(quarantine_path)
            
            AuditLog.objects.create(
                event_type=AuditLog.EventType.FILE_BLOCKED,
                severity=AuditLog.Severity.CRITICAL,
                message=f"File blocked: {original_filename}",
                file_upload_id=file_upload.id,
                session_id=session_id,
                metadata={'reason': reason, 'risk_score': scan_results['total_risk_score']}
            )
        
        elif decision == DecisionEngine.DECISION_MANUAL_REVIEW:
            file_upload.status = FileUpload.Status.PENDING_REVIEW
            # Keep in temp for admin review
            
            AuditLog.objects.create(
                event_type=AuditLog.EventType.DECISION_MANUAL,
                severity=AuditLog.Severity.WARNING,
                message=f"File pending review: {original_filename}",
                file_upload_id=file_upload.id,
                session_id=session_id,
                metadata={'reason': reason, 'risk_score': scan_results['total_risk_score']}
            )
        
        # Update session activity
        self._update_session_activity(session_id, client_ip, file_hash, 
                                       decision == DecisionEngine.DECISION_BLOCK)
        
        # Save final state
        file_upload.decision = decision
        file_upload.decision_reason = reason
        file_upload.decided_by = 'auto' if decision != DecisionEngine.DECISION_MANUAL_REVIEW else ''
        file_upload.decided_at = timezone.now() if decision != DecisionEngine.DECISION_MANUAL_REVIEW else None
        file_upload.save()
        
        return {
            'status': decision,
            'file_id': str(file_upload.id),
            'filename': original_filename,
            'risk_score': scan_results['total_risk_score'],
            'max_severity': scan_results['max_severity'],
            'reason': reason,
            'scan_summary': scan_results['summary'],
            'scan_duration_ms': scan_results['total_duration_ms'],
            'findings_count': sum(len(r.get('findings', [])) for r in scan_results.get('results', [])),
            'sanitized': file_upload.status == FileUpload.Status.SANITIZED,
            'sanitized_path': file_upload.sanitized_path if file_upload.sanitized_path else None,
        }
    
    def process_manual_decision(self, file_id: str, decision: str, admin_user: str = 'admin') -> Dict:
        """
        Process admin's manual decision on a pending file
        
        Args:
            file_id: UUID of the file
            decision: 'allow', 'sanitize', or 'block'
            admin_user: Username of admin making decision
        """
        from core.models import FileUpload
        from sanitizer.engine import SanitizationEngine
        from audit.models import AuditLog
        
        try:
            file_upload = FileUpload.objects.get(id=file_id)
        except FileUpload.DoesNotExist:
            return {'error': 'File not found', 'status': 'error'}
        
        if file_upload.status != FileUpload.Status.PENDING_REVIEW:
            return {'error': 'File is not pending review', 'status': 'error'}
        
        policy = self.get_active_policy()
        storage_path = Path(file_upload.storage_path)
        
        if decision == 'allow':
            file_upload.status = FileUpload.Status.ALLOWED
            final_path = self.upload_dir / storage_path.name
            self._move_file(storage_path, final_path)
            file_upload.storage_path = str(final_path)
            reason = "Manually approved by admin"
        
        elif decision == 'sanitize':
            sanitization_engine = SanitizationEngine(policy, str(self.sanitized_dir))
            sanit_result = sanitization_engine.sanitize(
                str(storage_path), 
                file_upload.original_filename
            )
            
            if sanit_result.success:
                file_upload.status = FileUpload.Status.SANITIZED
                file_upload.sanitized_path = sanit_result.output_path
                reason = f"Manually sanitized - {', '.join(sanit_result.changes_made[:3])}"
                
                quarantine_path = self.quarantine_dir / f"original_{storage_path.name}"
                self._move_file(storage_path, quarantine_path)
                file_upload.storage_path = str(quarantine_path)
            else:
                return {'error': f'Sanitization failed: {sanit_result.error}', 'status': 'error'}
        
        elif decision == 'block':
            file_upload.status = FileUpload.Status.BLOCKED
            quarantine_path = self.quarantine_dir / storage_path.name
            if storage_path != quarantine_path:
                self._move_file(storage_path, quarantine_path)
            file_upload.storage_path = str(quarantine_path)
            reason = "Manually blocked by admin"
        
        else:
            return {'error': 'Invalid decision', 'status': 'error'}
        
        file_upload.decision = decision
        file_upload.decision_reason = reason
        file_upload.decided_by = admin_user
        file_upload.decided_at = timezone.now()
        file_upload.save()
        
        AuditLog.objects.create(
            event_type=AuditLog.EventType.DECISION_MANUAL,
            message=f"Manual decision on {file_upload.original_filename}: {decision}",
            file_upload_id=file_upload.id,
            actor=admin_user,
            metadata={'decision': decision, 'reason': reason}
        )
        
        return {
            'status': decision,
            'file_id': str(file_upload.id),
            'reason': reason
        }
    
    def _check_rate_limit(self, session_id: str, client_ip: str, policy: Dict) -> Optional[str]:
        """Check if session has exceeded rate limits"""
        from core.models import SessionActivity
        
        if not session_id:
            return None
        
        rate_limit = policy.get('upload_rate_limit', 10)
        window_seconds = policy.get('rate_limit_window_seconds', 60)
        window_start = timezone.now() - timedelta(seconds=window_seconds)
        
        try:
            activity = SessionActivity.objects.filter(
                session_id=session_id,
                window_start__gte=window_start
            ).first()
            
            if activity and activity.upload_count >= rate_limit:
                return f"Rate limit exceeded: {activity.upload_count} uploads in {window_seconds}s"
        except Exception as e:
            logger.warning(f"Rate limit check error: {e}")
        
        return None
    
    def _update_session_activity(self, session_id: str, client_ip: str, 
                                  file_hash: str, was_blocked: bool):
        """Update session activity tracking"""
        from core.models import SessionActivity
        
        if not session_id:
            return
        
        try:
            activity, created = SessionActivity.objects.get_or_create(
                session_id=session_id,
                defaults={'client_ip': client_ip}
            )
            
            activity.upload_count += 1
            if was_blocked:
                activity.blocked_count += 1
            
            # Track recent hashes
            recent = activity.recent_hashes or []
            recent.append(file_hash)
            activity.recent_hashes = recent[-20:]  # Keep last 20
            
            # Check for suspicious patterns
            if activity.blocked_count >= 3:
                activity.is_flagged = True
                activity.flag_reason = f"Multiple blocked uploads ({activity.blocked_count})"
            
            # Check for duplicate hash uploads
            hash_counts = {}
            for h in activity.recent_hashes:
                hash_counts[h] = hash_counts.get(h, 0) + 1
            max_count = max(hash_counts.values()) if hash_counts else 0
            if max_count >= 3:
                activity.is_flagged = True
                activity.flag_reason = f"Repeated upload of same file ({max_count} times)"
            
            activity.save()
        except Exception as e:
            logger.warning(f"Session activity update error: {e}")
    
    def _move_file(self, src: Path, dest: Path):
        """Safely move a file"""
        import shutil
        try:
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(src), str(dest))
        except Exception as e:
            logger.error(f"Error moving file {src} to {dest}: {e}")
            raise
