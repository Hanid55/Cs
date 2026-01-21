"""
Core models for Firewall Gateway
Defines the main data structures for file uploads, scan results, and audit logs
"""

import uuid
from django.db import models
from django.utils import timezone


class FileUpload(models.Model):
    """
    Represents an uploaded file going through the firewall gateway
    """
    
    class Status(models.TextChoices):
        PENDING = 'pending', 'Pending Scan'
        SCANNING = 'scanning', 'Scanning'
        PENDING_REVIEW = 'pending_review', 'Pending Manual Review'
        ALLOWED = 'allowed', 'Allowed'
        SANITIZED = 'sanitized', 'Sanitized'
        QUARANTINED = 'quarantined', 'Quarantined'
        BLOCKED = 'blocked', 'Blocked'
    
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    
    # Original file information
    original_filename = models.CharField(max_length=255)
    original_extension = models.CharField(max_length=50, blank=True)
    original_size = models.BigIntegerField()  # bytes
    original_hash = models.CharField(max_length=64)  # SHA-256
    
    # Detected information
    detected_mime_type = models.CharField(max_length=100, blank=True)
    detected_extension = models.CharField(max_length=50, blank=True)
    mime_extension_match = models.BooleanField(default=True)
    
    # Storage paths (relative to storage directories)
    storage_path = models.CharField(max_length=500)
    sanitized_path = models.CharField(max_length=500, blank=True)
    
    # Processing state
    status = models.CharField(
        max_length=20,
        choices=Status.choices,
        default=Status.PENDING
    )
    risk_score = models.FloatField(default=0.0)  # 0.0 to 1.0
    
    # Decision information
    decision = models.CharField(max_length=50, blank=True)
    decision_reason = models.TextField(blank=True)
    decided_by = models.CharField(max_length=100, blank=True)  # 'auto' or admin username
    decided_at = models.DateTimeField(null=True, blank=True)
    
    # Session tracking for stateful inspection
    session_id = models.CharField(max_length=100, blank=True)
    client_ip = models.GenericIPAddressField(null=True, blank=True)
    user_agent = models.CharField(max_length=500, blank=True)
    
    # Timestamps
    uploaded_at = models.DateTimeField(auto_now_add=True)
    scan_started_at = models.DateTimeField(null=True, blank=True)
    scan_completed_at = models.DateTimeField(null=True, blank=True)
    
    class Meta:
        ordering = ['-uploaded_at']
        indexes = [
            models.Index(fields=['status']),
            models.Index(fields=['original_hash']),
            models.Index(fields=['session_id']),
            models.Index(fields=['uploaded_at']),
        ]
    
    def __str__(self):
        return f"{self.original_filename} ({self.status})"
    
    @property
    def scan_duration(self):
        """Returns scan duration in seconds"""
        if self.scan_started_at and self.scan_completed_at:
            return (self.scan_completed_at - self.scan_started_at).total_seconds()
        return None


class ScanResult(models.Model):
    """
    Individual scan result from a specific scanner
    """
    
    class ScannerType(models.TextChoices):
        FILE_ID = 'file_id', 'File Identification'
        ARCHIVE = 'archive', 'Archive Scanner'
        CODE = 'code', 'Static Code Analysis'
        STEGO = 'stego', 'Steganography Detection'
        SIGNATURE = 'signature', 'Signature Scanner (YARA)'
    
    class Severity(models.TextChoices):
        CLEAN = 'clean', 'Clean'
        LOW = 'low', 'Low Risk'
        MEDIUM = 'medium', 'Medium Risk'
        HIGH = 'high', 'High Risk'
        CRITICAL = 'critical', 'Critical'
    
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    file_upload = models.ForeignKey(
        FileUpload,
        on_delete=models.CASCADE,
        related_name='scan_results'
    )
    
    scanner_type = models.CharField(max_length=20, choices=ScannerType.choices)
    severity = models.CharField(max_length=20, choices=Severity.choices, default=Severity.CLEAN)
    risk_contribution = models.FloatField(default=0.0)  # 0.0 to 1.0
    
    # Findings
    findings = models.JSONField(default=list)  # List of finding objects
    summary = models.TextField(blank=True)
    
    # Scanner metadata
    scanner_version = models.CharField(max_length=50, blank=True)
    scan_duration_ms = models.IntegerField(default=0)
    
    # Timestamps
    started_at = models.DateTimeField(auto_now_add=True)
    completed_at = models.DateTimeField(null=True, blank=True)
    
    class Meta:
        ordering = ['-started_at']
        unique_together = ['file_upload', 'scanner_type']
    
    def __str__(self):
        return f"{self.scanner_type} - {self.severity}"


class SessionActivity(models.Model):
    """
    Tracks session-level behavior for stateful inspection
    """
    session_id = models.CharField(max_length=100, db_index=True)
    client_ip = models.GenericIPAddressField()
    
    # Activity counters
    upload_count = models.IntegerField(default=0)
    blocked_count = models.IntegerField(default=0)
    
    # Recent hashes for similarity detection
    recent_hashes = models.JSONField(default=list)
    
    # Time window
    window_start = models.DateTimeField(auto_now_add=True)
    last_activity = models.DateTimeField(auto_now=True)
    
    # Escalation
    is_flagged = models.BooleanField(default=False)
    flag_reason = models.TextField(blank=True)
    
    class Meta:
        indexes = [
            models.Index(fields=['session_id', 'window_start']),
        ]
    
    def __str__(self):
        return f"Session {self.session_id[:8]}... - {self.upload_count} uploads"


class HashBlacklist(models.Model):
    """
    Known malicious file hashes
    """
    hash_value = models.CharField(max_length=64, unique=True, db_index=True)
    hash_type = models.CharField(max_length=20, default='sha256')
    description = models.TextField(blank=True)
    source = models.CharField(max_length=100, blank=True)
    added_at = models.DateTimeField(auto_now_add=True)
    
    def __str__(self):
        return f"{self.hash_value[:16]}... - {self.description[:50]}"
