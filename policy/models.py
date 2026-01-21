"""
Policy models for Firewall Gateway
Defines security policies and profiles that control firewall behavior
"""

import uuid
from django.db import models
from django.core.validators import MinValueValidator, MaxValueValidator


class SecurityPolicy(models.Model):
    """
    Main security policy configuration - configurable via UI
    Only one active policy at a time
    """
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    name = models.CharField(max_length=100, unique=True)
    description = models.TextField(blank=True)
    is_active = models.BooleanField(default=False)
    
    # File size limits
    max_file_size_mb = models.IntegerField(
        default=10,
        validators=[MinValueValidator(1), MaxValueValidator(100)]
    )
    
    # File type restrictions
    allowed_extensions = models.JSONField(default=list)  # e.g., ['png', 'jpg', 'pdf']
    blocked_extensions = models.JSONField(default=list)  # e.g., ['exe', 'bat', 'ps1']
    allowed_mime_types = models.JSONField(default=list)
    
    # Scanner toggles
    enable_file_id_scan = models.BooleanField(default=True)
    enable_archive_scan = models.BooleanField(default=True)
    enable_code_scan = models.BooleanField(default=True)
    enable_stego_scan = models.BooleanField(default=True)
    enable_signature_scan = models.BooleanField(default=True)
    
    # Sanitization
    enable_sanitization = models.BooleanField(default=True)
    
    # Decision thresholds
    auto_block_threshold = models.FloatField(
        default=0.8,
        validators=[MinValueValidator(0.0), MaxValueValidator(1.0)],
        help_text="Risk score above which files are automatically blocked"
    )
    auto_sanitize_threshold = models.FloatField(
        default=0.4,
        validators=[MinValueValidator(0.0), MaxValueValidator(1.0)],
        help_text="Risk score above which files are automatically sanitized"
    )
    
    # Decision mode
    class DecisionMode(models.TextChoices):
        AUTO = 'auto', 'Automatic'
        MANUAL = 'manual', 'Manual Review'
        HYBRID = 'hybrid', 'Hybrid (High-risk to manual)'
    
    decision_mode = models.CharField(
        max_length=20,
        choices=DecisionMode.choices,
        default=DecisionMode.AUTO
    )
    
    # Archive scanning limits
    max_archive_depth = models.IntegerField(default=3)
    max_archive_files = models.IntegerField(default=100)
    
    # Rate limiting
    upload_rate_limit = models.IntegerField(
        default=10,
        help_text="Maximum uploads per session per time window"
    )
    rate_limit_window_seconds = models.IntegerField(default=60)
    
    # Timestamps
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    
    class Meta:
        verbose_name_plural = "Security Policies"
    
    def __str__(self):
        status = "ACTIVE" if self.is_active else "inactive"
        return f"{self.name} ({status})"
    
    def save(self, *args, **kwargs):
        # Ensure only one active policy
        if self.is_active:
            SecurityPolicy.objects.filter(is_active=True).exclude(pk=self.pk).update(is_active=False)
        super().save(*args, **kwargs)
    
    def to_dict(self):
        """Convert policy to dictionary for scanner consumption"""
        return {
            'max_file_size_mb': self.max_file_size_mb,
            'allowed_extensions': self.allowed_extensions,
            'blocked_extensions': self.blocked_extensions,
            'allowed_mime_types': self.allowed_mime_types,
            'enable_file_id_scan': self.enable_file_id_scan,
            'enable_archive_scan': self.enable_archive_scan,
            'enable_code_scan': self.enable_code_scan,
            'enable_stego_scan': self.enable_stego_scan,
            'enable_signature_scan': self.enable_signature_scan,
            'enable_sanitization': self.enable_sanitization,
            'auto_block_threshold': self.auto_block_threshold,
            'auto_sanitize_threshold': self.auto_sanitize_threshold,
            'decision_mode': self.decision_mode,
            'max_archive_depth': self.max_archive_depth,
            'max_archive_files': self.max_archive_files,
            'upload_rate_limit': self.upload_rate_limit,
            'rate_limit_window_seconds': self.rate_limit_window_seconds,
        }


class PolicyProfile(models.Model):
    """
    Predefined policy profiles for quick switching
    """
    class ProfileType(models.TextChoices):
        STRICT = 'strict', 'Strict (Enterprise/University)'
        BALANCED = 'balanced', 'Balanced (Default)'
        PERMISSIVE = 'permissive', 'Permissive (Internal/Trusted)'
        CUSTOM = 'custom', 'Custom'
    
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    name = models.CharField(max_length=100)
    profile_type = models.CharField(
        max_length=20,
        choices=ProfileType.choices,
        default=ProfileType.BALANCED
    )
    description = models.TextField(blank=True)
    
    # Profile configuration (stored as JSON for flexibility)
    configuration = models.JSONField(default=dict)
    
    # Is this a system-defined profile?
    is_system = models.BooleanField(default=False)
    
    created_at = models.DateTimeField(auto_now_add=True)
    
    def __str__(self):
        return f"{self.name} ({self.profile_type})"
    
    @classmethod
    def create_default_profiles(cls):
        """Create the default system profiles"""
        profiles = [
            {
                'name': 'Strict',
                'profile_type': cls.ProfileType.STRICT,
                'description': 'Maximum security for enterprise/university environments',
                'is_system': True,
                'configuration': {
                    'max_file_size_mb': 5,
                    'allowed_extensions': ['png', 'jpg', 'jpeg', 'pdf', 'txt'],
                    'blocked_extensions': ['exe', 'bat', 'ps1', 'cmd', 'vbs', 'js', 'msi', 'dll', 'zip', 'rar', '7z'],
                    'enable_file_id_scan': True,
                    'enable_archive_scan': True,
                    'enable_code_scan': True,
                    'enable_stego_scan': True,
                    'enable_signature_scan': True,
                    'enable_sanitization': True,
                    'auto_block_threshold': 0.5,
                    'auto_sanitize_threshold': 0.2,
                    'decision_mode': 'hybrid',
                    'max_archive_depth': 2,
                    'upload_rate_limit': 5,
                }
            },
            {
                'name': 'Balanced',
                'profile_type': cls.ProfileType.BALANCED,
                'description': 'Default balanced security settings',
                'is_system': True,
                'configuration': {
                    'max_file_size_mb': 10,
                    'allowed_extensions': ['png', 'jpg', 'jpeg', 'gif', 'pdf', 'doc', 'docx', 'txt', 'zip'],
                    'blocked_extensions': ['exe', 'bat', 'ps1', 'cmd', 'vbs', 'msi', 'dll'],
                    'enable_file_id_scan': True,
                    'enable_archive_scan': True,
                    'enable_code_scan': True,
                    'enable_stego_scan': True,
                    'enable_signature_scan': True,
                    'enable_sanitization': True,
                    'auto_block_threshold': 0.8,
                    'auto_sanitize_threshold': 0.4,
                    'decision_mode': 'auto',
                    'max_archive_depth': 3,
                    'upload_rate_limit': 10,
                }
            },
            {
                'name': 'Permissive',
                'profile_type': cls.ProfileType.PERMISSIVE,
                'description': 'Relaxed settings for internal/trusted environments',
                'is_system': True,
                'configuration': {
                    'max_file_size_mb': 50,
                    'allowed_extensions': ['*'],  # All extensions
                    'blocked_extensions': ['exe', 'bat', 'ps1'],
                    'enable_file_id_scan': True,
                    'enable_archive_scan': True,
                    'enable_code_scan': False,
                    'enable_stego_scan': False,
                    'enable_signature_scan': True,
                    'enable_sanitization': False,
                    'auto_block_threshold': 0.9,
                    'auto_sanitize_threshold': 0.7,
                    'decision_mode': 'auto',
                    'max_archive_depth': 5,
                    'upload_rate_limit': 50,
                }
            },
        ]
        
        for profile_data in profiles:
            cls.objects.get_or_create(
                name=profile_data['name'],
                defaults=profile_data
            )
