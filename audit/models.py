"""
Audit models for Firewall Gateway
Tracks all security events and actions for compliance and analysis
"""

import uuid
from django.db import models
from django.utils import timezone


class AuditLog(models.Model):
    """
    Comprehensive audit logging for all firewall actions
    """
    
    class EventType(models.TextChoices):
        FILE_UPLOAD = 'file_upload', 'File Upload'
        SCAN_STARTED = 'scan_started', 'Scan Started'
        SCAN_COMPLETED = 'scan_completed', 'Scan Completed'
        THREAT_DETECTED = 'threat_detected', 'Threat Detected'
        DECISION_AUTO = 'decision_auto', 'Automatic Decision'
        DECISION_MANUAL = 'decision_manual', 'Manual Decision'
        FILE_ALLOWED = 'file_allowed', 'File Allowed'
        FILE_BLOCKED = 'file_blocked', 'File Blocked'
        FILE_SANITIZED = 'file_sanitized', 'File Sanitized'
        FILE_QUARANTINED = 'file_quarantined', 'File Quarantined'
        POLICY_CHANGED = 'policy_changed', 'Policy Changed'
        RATE_LIMIT_HIT = 'rate_limit_hit', 'Rate Limit Hit'
        SESSION_FLAGGED = 'session_flagged', 'Session Flagged'
    
    class Severity(models.TextChoices):
        INFO = 'info', 'Info'
        WARNING = 'warning', 'Warning'
        ERROR = 'error', 'Error'
        CRITICAL = 'critical', 'Critical'
    
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    
    # Event details
    event_type = models.CharField(max_length=30, choices=EventType.choices)
    severity = models.CharField(max_length=20, choices=Severity.choices, default=Severity.INFO)
    message = models.TextField()
    
    # Related objects
    file_upload_id = models.UUIDField(null=True, blank=True, db_index=True)
    policy_id = models.UUIDField(null=True, blank=True)
    
    # Context
    session_id = models.CharField(max_length=100, blank=True, db_index=True)
    client_ip = models.GenericIPAddressField(null=True, blank=True)
    user_agent = models.CharField(max_length=500, blank=True)
    
    # Actor information
    actor = models.CharField(max_length=100, blank=True)  # 'system', 'auto', or username
    
    # Additional metadata
    metadata = models.JSONField(default=dict)
    
    # Timestamp
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    
    class Meta:
        ordering = ['-created_at']
        indexes = [
            models.Index(fields=['event_type', 'created_at']),
            models.Index(fields=['severity', 'created_at']),
        ]
    
    def __str__(self):
        return f"[{self.severity}] {self.event_type} - {self.message[:50]}"


class DashboardStats(models.Model):
    """
    Aggregated statistics for dashboard display
    Updated periodically or on-demand
    """
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    
    # Time period
    period_start = models.DateTimeField()
    period_end = models.DateTimeField()
    period_type = models.CharField(max_length=20)  # 'hourly', 'daily', 'weekly'
    
    # File statistics
    total_uploads = models.IntegerField(default=0)
    total_allowed = models.IntegerField(default=0)
    total_blocked = models.IntegerField(default=0)
    total_sanitized = models.IntegerField(default=0)
    total_quarantined = models.IntegerField(default=0)
    total_pending = models.IntegerField(default=0)
    
    # Threat statistics
    threats_detected = models.IntegerField(default=0)
    high_risk_files = models.IntegerField(default=0)
    
    # Performance
    avg_scan_time_ms = models.FloatField(default=0.0)
    total_data_processed_mb = models.FloatField(default=0.0)
    
    # Risk distribution
    risk_distribution = models.JSONField(default=dict)
    # e.g., {'clean': 50, 'low': 20, 'medium': 15, 'high': 10, 'critical': 5}
    
    # Top threats
    top_threats = models.JSONField(default=list)
    
    # File type distribution
    file_type_distribution = models.JSONField(default=dict)
    
    created_at = models.DateTimeField(auto_now_add=True)
    
    class Meta:
        ordering = ['-period_start']
        unique_together = ['period_start', 'period_type']
    
    def __str__(self):
        return f"Stats: {self.period_type} from {self.period_start}"
