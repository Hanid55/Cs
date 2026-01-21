"""
REST API Views for Firewall Gateway
"""

from rest_framework import viewsets, status
from rest_framework.decorators import api_view, action
from rest_framework.response import Response
from rest_framework.parsers import MultiPartParser, FormParser, JSONParser
from django.http import FileResponse, Http404
from django.utils import timezone
from datetime import timedelta
import logging

from core.models import FileUpload, ScanResult, SessionActivity, HashBlacklist
from core.services import FileProcessor

logger = logging.getLogger('firewall')


class FileUploadViewSet(viewsets.ViewSet):
    """
    ViewSet for file upload operations
    """
    parser_classes = [MultiPartParser, FormParser, JSONParser]
    
    def create(self, request):
        """
        Upload a file for scanning
        POST /api/files/
        """
        if 'file' not in request.FILES:
            return Response(
                {'error': 'No file provided'},
                status=status.HTTP_400_BAD_REQUEST
            )
        
        uploaded_file = request.FILES['file']
        
        # Get session info
        session_id = request.session.session_key or ''
        if not session_id:
            request.session.create()
            session_id = request.session.session_key
        
        client_ip = self._get_client_ip(request)
        user_agent = request.META.get('HTTP_USER_AGENT', '')
        
        # Process file
        processor = FileProcessor()
        result = processor.process_upload(
            uploaded_file,
            session_id=session_id,
            client_ip=client_ip,
            user_agent=user_agent
        )
        
        # Determine response status code
        if result.get('status') == 'error':
            return Response(result, status=status.HTTP_500_INTERNAL_SERVER_ERROR)
        elif result.get('status') == 'blocked':
            return Response(result, status=status.HTTP_403_FORBIDDEN)
        elif result.get('status') == 'manual_review':
            return Response(result, status=status.HTTP_202_ACCEPTED)
        
        return Response(result, status=status.HTTP_201_CREATED)
    
    def list(self, request):
        """
        List all file uploads with filtering
        GET /api/files/
        """
        queryset = FileUpload.objects.all()
        
        # Filter by status
        status_filter = request.query_params.get('status')
        if status_filter:
            queryset = queryset.filter(status=status_filter)
        
        # Filter by date range
        days = request.query_params.get('days')
        if days:
            cutoff = timezone.now() - timedelta(days=int(days))
            queryset = queryset.filter(uploaded_at__gte=cutoff)
        
        # Pagination
        limit = min(int(request.query_params.get('limit', 50)), 100)
        offset = int(request.query_params.get('offset', 0))
        
        files = queryset[offset:offset + limit]
        
        return Response({
            'count': queryset.count(),
            'files': [self._serialize_file(f) for f in files]
        })
    
    def retrieve(self, request, pk=None):
        """
        Get details of a specific file
        GET /api/files/{id}/
        """
        try:
            file_upload = FileUpload.objects.get(id=pk)
        except FileUpload.DoesNotExist:
            return Response(
                {'error': 'File not found'},
                status=status.HTTP_404_NOT_FOUND
            )
        
        # Get scan results
        scan_results = ScanResult.objects.filter(file_upload=file_upload)
        
        return Response({
            **self._serialize_file(file_upload),
            'scan_results': [self._serialize_scan_result(sr) for sr in scan_results]
        })
    
    @action(detail=False, methods=['get'])
    def pending(self, request):
        """
        Get files pending manual review
        GET /api/files/pending/
        """
        files = FileUpload.objects.filter(status=FileUpload.Status.PENDING_REVIEW)
        return Response({
            'count': files.count(),
            'files': [self._serialize_file(f) for f in files]
        })
    
    @action(detail=True, methods=['post'])
    def decide(self, request, pk=None):
        """
        Make a manual decision on a pending file
        POST /api/files/{id}/decide/
        Body: {"decision": "allow|sanitize|block"}
        """
        decision = request.data.get('decision')
        if decision not in ['allow', 'sanitize', 'block']:
            return Response(
                {'error': 'Invalid decision. Must be allow, sanitize, or block'},
                status=status.HTTP_400_BAD_REQUEST
            )
        
        processor = FileProcessor()
        result = processor.process_manual_decision(
            pk,
            decision,
            admin_user=request.user.username if request.user.is_authenticated else 'admin'
        )
        
        if result.get('status') == 'error':
            return Response(result, status=status.HTTP_400_BAD_REQUEST)
        
        return Response(result)
    
    @action(detail=True, methods=['get'])
    def download(self, request, pk=None):
        """
        Download the file (sanitized version if available)
        GET /api/files/{id}/download/
        """
        import mimetypes
        import urllib.parse
        from django.http import FileResponse
        
        try:
            file_upload = FileUpload.objects.get(id=pk)
        except FileUpload.DoesNotExist:
            raise Http404("File not found")
        
        # Only allow download of allowed or sanitized files
        if file_upload.status not in [FileUpload.Status.ALLOWED, FileUpload.Status.SANITIZED]:
            return Response(
                {'error': 'File is not available for download'},
                status=status.HTTP_403_FORBIDDEN
            )
        
        # Prefer sanitized version
        if file_upload.sanitized_path:
            file_path = file_upload.sanitized_path
        else:
            file_path = file_upload.storage_path
        
        try:
            # Use FileResponse for efficient streaming
            file_handle = open(file_path, 'rb')
            
            # Determine content type
            content_type = file_upload.detected_mime_type
            if not content_type:
                content_type, _ = mimetypes.guess_type(file_upload.original_filename)
                if not content_type:
                    content_type = 'application/octet-stream'
            
            # Get clean filename
            filename = file_upload.original_filename
            
            # Encode filename for Content-Disposition header (RFC 5987)
            # This handles special characters properly
            ascii_filename = filename.encode('ascii', 'ignore').decode('ascii')
            if ascii_filename != filename:
                # Filename has non-ASCII characters, use RFC 5987 encoding
                encoded_filename = urllib.parse.quote(filename)
                content_disposition = f"attachment; filename=\"{ascii_filename}\"; filename*=UTF-8''{encoded_filename}"
            else:
                # Simple ASCII filename
                content_disposition = f'attachment; filename="{filename}"'
            
            response = FileResponse(
                file_handle,
                content_type=content_type,
                as_attachment=True,
                filename=filename
            )
            
            # Override with our properly encoded header
            response['Content-Disposition'] = content_disposition
            response['Access-Control-Expose-Headers'] = 'Content-Disposition'
            
            return response
            
        except FileNotFoundError:
            raise Http404("File not found on disk")
    
    def _get_client_ip(self, request):
        """Get client IP from request"""
        x_forwarded_for = request.META.get('HTTP_X_FORWARDED_FOR')
        if x_forwarded_for:
            return x_forwarded_for.split(',')[0].strip()
        return request.META.get('REMOTE_ADDR', '')
    
    def _serialize_file(self, file_upload):
        """Serialize FileUpload model"""
        return {
            'id': str(file_upload.id),
            'filename': file_upload.original_filename,
            'extension': file_upload.original_extension,
            'size': file_upload.original_size,
            'hash': file_upload.original_hash,
            'mime_type': file_upload.detected_mime_type,
            'mime_extension_match': file_upload.mime_extension_match,
            'status': file_upload.status,
            'risk_score': file_upload.risk_score,
            'decision': file_upload.decision,
            'decision_reason': file_upload.decision_reason,
            'decided_by': file_upload.decided_by,
            'decided_at': file_upload.decided_at.isoformat() if file_upload.decided_at else None,
            'uploaded_at': file_upload.uploaded_at.isoformat(),
            'scan_duration': file_upload.scan_duration,
            'has_sanitized': bool(file_upload.sanitized_path),
        }
    
    def _serialize_scan_result(self, scan_result):
        """Serialize ScanResult model"""
        return {
            'id': str(scan_result.id),
            'scanner_type': scan_result.scanner_type,
            'severity': scan_result.severity,
            'risk_contribution': scan_result.risk_contribution,
            'findings': scan_result.findings,
            'summary': scan_result.summary,
            'scan_duration_ms': scan_result.scan_duration_ms,
        }


@api_view(['GET'])
def dashboard_stats(request):
    """
    Get dashboard statistics
    GET /api/dashboard/
    """
    from django.db.models import Count, Avg
    
    # Time range
    days = int(request.query_params.get('days', 7))
    cutoff = timezone.now() - timedelta(days=days)
    
    queryset = FileUpload.objects.filter(uploaded_at__gte=cutoff)
    
    # Get counts by status
    status_counts = queryset.values('status').annotate(count=Count('id'))
    
    # Get average scan time
    avg_scan_time = None
    files_with_time = queryset.exclude(scan_started_at=None).exclude(scan_completed_at=None)
    if files_with_time.exists():
        # Calculate average manually since we can't use F expressions across DateTimeFields easily
        total_time = 0
        count = 0
        for f in files_with_time[:100]:  # Limit for performance
            if f.scan_duration:
                total_time += f.scan_duration
                count += 1
        if count > 0:
            avg_scan_time = total_time / count * 1000  # Convert to ms
    
    # Risk distribution
    risk_ranges = {
        'clean': queryset.filter(risk_score__lt=0.2).count(),
        'low': queryset.filter(risk_score__gte=0.2, risk_score__lt=0.4).count(),
        'medium': queryset.filter(risk_score__gte=0.4, risk_score__lt=0.6).count(),
        'high': queryset.filter(risk_score__gte=0.6, risk_score__lt=0.8).count(),
        'critical': queryset.filter(risk_score__gte=0.8).count(),
    }
    
    # File type distribution
    type_counts = queryset.values('original_extension').annotate(count=Count('id')).order_by('-count')[:10]
    
    # Threats detected (files with high risk or blocked)
    threats_count = queryset.filter(status__in=['blocked', 'quarantined']).count()
    
    # Pending review count
    pending_count = FileUpload.objects.filter(status=FileUpload.Status.PENDING_REVIEW).count()
    
    return Response({
        'period_days': days,
        'total_uploads': queryset.count(),
        'status_distribution': {s['status']: s['count'] for s in status_counts},
        'risk_distribution': risk_ranges,
        'file_type_distribution': {t['original_extension']: t['count'] for t in type_counts},
        'threats_detected': threats_count,
        'pending_review': pending_count,
        'avg_scan_time_ms': avg_scan_time,
    })


@api_view(['GET'])
def recent_threats(request):
    """
    Get recent threats (blocked and quarantined files)
    GET /api/dashboard/threats/
    """
    limit = min(int(request.query_params.get('limit', 10)), 50)
    
    threats = FileUpload.objects.filter(
        status__in=['blocked', 'quarantined']
    ).order_by('-uploaded_at')[:limit]
    
    return Response({
        'threats': [{
            'id': str(t.id),
            'filename': t.original_filename,
            'risk_score': t.risk_score,
            'status': t.status,
            'reason': t.decision_reason,
            'uploaded_at': t.uploaded_at.isoformat(),
        } for t in threats]
    })
