"""
Policy API Views for Firewall Gateway
"""

from rest_framework import viewsets, status
from rest_framework.decorators import api_view, action
from rest_framework.response import Response
from policy.models import SecurityPolicy, PolicyProfile
import logging

logger = logging.getLogger('firewall')


class SecurityPolicyViewSet(viewsets.ViewSet):
    """
    ViewSet for security policy management
    """
    
    def list(self, request):
        """
        List all policies
        GET /api/policies/
        """
        policies = SecurityPolicy.objects.all()
        return Response({
            'policies': [self._serialize_policy(p) for p in policies]
        })
    
    def retrieve(self, request, pk=None):
        """
        Get a specific policy
        GET /api/policies/{id}/
        """
        try:
            policy = SecurityPolicy.objects.get(id=pk)
        except SecurityPolicy.DoesNotExist:
            return Response(
                {'error': 'Policy not found'},
                status=status.HTTP_404_NOT_FOUND
            )
        
        return Response(self._serialize_policy(policy))
    
    def create(self, request):
        """
        Create a new policy
        POST /api/policies/
        """
        try:
            policy = SecurityPolicy.objects.create(
                name=request.data.get('name', 'New Policy'),
                description=request.data.get('description', ''),
                max_file_size_mb=request.data.get('max_file_size_mb', 10),
                allowed_extensions=request.data.get('allowed_extensions', []),
                blocked_extensions=request.data.get('blocked_extensions', []),
                allowed_mime_types=request.data.get('allowed_mime_types', []),
                enable_file_id_scan=request.data.get('enable_file_id_scan', True),
                enable_archive_scan=request.data.get('enable_archive_scan', True),
                enable_code_scan=request.data.get('enable_code_scan', True),
                enable_stego_scan=request.data.get('enable_stego_scan', True),
                enable_signature_scan=request.data.get('enable_signature_scan', True),
                enable_sanitization=request.data.get('enable_sanitization', True),
                auto_block_threshold=request.data.get('auto_block_threshold', 0.8),
                auto_sanitize_threshold=request.data.get('auto_sanitize_threshold', 0.4),
                decision_mode=request.data.get('decision_mode', 'auto'),
                max_archive_depth=request.data.get('max_archive_depth', 3),
                max_archive_files=request.data.get('max_archive_files', 100),
                upload_rate_limit=request.data.get('upload_rate_limit', 10),
                rate_limit_window_seconds=request.data.get('rate_limit_window_seconds', 60),
            )
            return Response(self._serialize_policy(policy), status=status.HTTP_201_CREATED)
        except Exception as e:
            return Response(
                {'error': str(e)},
                status=status.HTTP_400_BAD_REQUEST
            )
    
    def update(self, request, pk=None):
        """
        Update a policy
        PUT /api/policies/{id}/
        """
        try:
            policy = SecurityPolicy.objects.get(id=pk)
        except SecurityPolicy.DoesNotExist:
            return Response(
                {'error': 'Policy not found'},
                status=status.HTTP_404_NOT_FOUND
            )
        
        # Update fields
        for field in ['name', 'description', 'max_file_size_mb', 'allowed_extensions',
                      'blocked_extensions', 'allowed_mime_types', 'enable_file_id_scan',
                      'enable_archive_scan', 'enable_code_scan', 'enable_stego_scan',
                      'enable_signature_scan', 'enable_sanitization', 'auto_block_threshold',
                      'auto_sanitize_threshold', 'decision_mode', 'max_archive_depth',
                      'max_archive_files', 'upload_rate_limit', 'rate_limit_window_seconds']:
            if field in request.data:
                setattr(policy, field, request.data[field])
        
        policy.save()
        return Response(self._serialize_policy(policy))
    
    def destroy(self, request, pk=None):
        """
        Delete a policy
        DELETE /api/policies/{id}/
        """
        try:
            policy = SecurityPolicy.objects.get(id=pk)
            if policy.is_active:
                return Response(
                    {'error': 'Cannot delete active policy'},
                    status=status.HTTP_400_BAD_REQUEST
                )
            policy.delete()
            return Response(status=status.HTTP_204_NO_CONTENT)
        except SecurityPolicy.DoesNotExist:
            return Response(
                {'error': 'Policy not found'},
                status=status.HTTP_404_NOT_FOUND
            )
    
    @action(detail=True, methods=['post'])
    def activate(self, request, pk=None):
        """
        Activate a policy (deactivates others)
        POST /api/policies/{id}/activate/
        """
        try:
            policy = SecurityPolicy.objects.get(id=pk)
            policy.is_active = True
            policy.save()  # This will deactivate others
            
            from audit.models import AuditLog
            AuditLog.objects.create(
                event_type=AuditLog.EventType.POLICY_CHANGED,
                message=f"Policy activated: {policy.name}",
                policy_id=policy.id,
                actor=request.user.username if request.user.is_authenticated else 'admin'
            )
            
            return Response({'status': 'activated', 'policy': self._serialize_policy(policy)})
        except SecurityPolicy.DoesNotExist:
            return Response(
                {'error': 'Policy not found'},
                status=status.HTTP_404_NOT_FOUND
            )
    
    @action(detail=False, methods=['get'])
    def active(self, request):
        """
        Get the currently active policy
        GET /api/policies/active/
        """
        policy = SecurityPolicy.objects.filter(is_active=True).first()
        if not policy:
            # Return default policy
            from django.conf import settings
            return Response({
                'is_default': True,
                **settings.DEFAULT_SECURITY_POLICY
            })
        
        return Response(self._serialize_policy(policy))
    
    def _serialize_policy(self, policy):
        """Serialize SecurityPolicy model"""
        return {
            'id': str(policy.id),
            'name': policy.name,
            'description': policy.description,
            'is_active': policy.is_active,
            'max_file_size_mb': policy.max_file_size_mb,
            'allowed_extensions': policy.allowed_extensions,
            'blocked_extensions': policy.blocked_extensions,
            'allowed_mime_types': policy.allowed_mime_types,
            'enable_file_id_scan': policy.enable_file_id_scan,
            'enable_archive_scan': policy.enable_archive_scan,
            'enable_code_scan': policy.enable_code_scan,
            'enable_stego_scan': policy.enable_stego_scan,
            'enable_signature_scan': policy.enable_signature_scan,
            'enable_sanitization': policy.enable_sanitization,
            'auto_block_threshold': policy.auto_block_threshold,
            'auto_sanitize_threshold': policy.auto_sanitize_threshold,
            'decision_mode': policy.decision_mode,
            'max_archive_depth': policy.max_archive_depth,
            'max_archive_files': policy.max_archive_files,
            'upload_rate_limit': policy.upload_rate_limit,
            'rate_limit_window_seconds': policy.rate_limit_window_seconds,
            'created_at': policy.created_at.isoformat(),
            'updated_at': policy.updated_at.isoformat(),
        }


class PolicyProfileViewSet(viewsets.ViewSet):
    """
    ViewSet for policy profiles (presets)
    """
    
    def list(self, request):
        """
        List all profiles
        GET /api/profiles/
        """
        # Ensure default profiles exist
        PolicyProfile.create_default_profiles()
        
        profiles = PolicyProfile.objects.all()
        return Response({
            'profiles': [{
                'id': str(p.id),
                'name': p.name,
                'profile_type': p.profile_type,
                'description': p.description,
                'is_system': p.is_system,
                'configuration': p.configuration,
            } for p in profiles]
        })
    
    @action(detail=True, methods=['post'])
    def apply(self, request, pk=None):
        """
        Apply a profile to the active policy (or create new policy from profile)
        POST /api/profiles/{id}/apply/
        """
        try:
            profile = PolicyProfile.objects.get(id=pk)
        except PolicyProfile.DoesNotExist:
            return Response(
                {'error': 'Profile not found'},
                status=status.HTTP_404_NOT_FOUND
            )
        
        # Get or create active policy
        policy = SecurityPolicy.objects.filter(is_active=True).first()
        
        if not policy:
            # Create new policy from profile
            policy = SecurityPolicy.objects.create(
                name=f"{profile.name} Policy",
                description=f"Created from {profile.profile_type} profile",
                is_active=True,
                **profile.configuration
            )
        else:
            # Update existing policy with profile settings
            for key, value in profile.configuration.items():
                if hasattr(policy, key):
                    setattr(policy, key, value)
            policy.save()
        
        from audit.models import AuditLog
        AuditLog.objects.create(
            event_type=AuditLog.EventType.POLICY_CHANGED,
            message=f"Profile applied: {profile.name}",
            policy_id=policy.id,
            actor=request.user.username if request.user.is_authenticated else 'admin'
        )
        
        return Response({
            'status': 'applied',
            'profile': profile.name,
            'policy_id': str(policy.id)
        })
