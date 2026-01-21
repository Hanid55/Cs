"""
Audit API Views for Firewall Gateway
"""

from rest_framework import viewsets, status
from rest_framework.decorators import api_view
from rest_framework.response import Response
from django.utils import timezone
from datetime import timedelta

from audit.models import AuditLog, DashboardStats
import logging

logger = logging.getLogger('firewall')


class AuditLogViewSet(viewsets.ViewSet):
    """
    ViewSet for audit log viewing
    """
    
    def list(self, request):
        """
        List audit logs with filtering
        GET /api/audit/
        """
        queryset = AuditLog.objects.all()
        
        # Filter by event type
        event_type = request.query_params.get('event_type')
        if event_type:
            queryset = queryset.filter(event_type=event_type)
        
        # Filter by severity
        severity = request.query_params.get('severity')
        if severity:
            queryset = queryset.filter(severity=severity)
        
        # Filter by file
        file_id = request.query_params.get('file_id')
        if file_id:
            queryset = queryset.filter(file_upload_id=file_id)
        
        # Filter by date range
        days = request.query_params.get('days')
        if days:
            cutoff = timezone.now() - timedelta(days=int(days))
            queryset = queryset.filter(created_at__gte=cutoff)
        
        # Pagination
        limit = min(int(request.query_params.get('limit', 50)), 200)
        offset = int(request.query_params.get('offset', 0))
        
        logs = queryset[offset:offset + limit]
        
        return Response({
            'count': queryset.count(),
            'logs': [{
                'id': str(log.id),
                'event_type': log.event_type,
                'severity': log.severity,
                'message': log.message,
                'file_upload_id': str(log.file_upload_id) if log.file_upload_id else None,
                'session_id': log.session_id,
                'client_ip': log.client_ip,
                'actor': log.actor,
                'metadata': log.metadata,
                'created_at': log.created_at.isoformat(),
            } for log in logs]
        })
    
    def retrieve(self, request, pk=None):
        """
        Get a specific audit log
        GET /api/audit/{id}/
        """
        try:
            log = AuditLog.objects.get(id=pk)
        except AuditLog.DoesNotExist:
            return Response(
                {'error': 'Audit log not found'},
                status=status.HTTP_404_NOT_FOUND
            )
        
        return Response({
            'id': str(log.id),
            'event_type': log.event_type,
            'severity': log.severity,
            'message': log.message,
            'file_upload_id': str(log.file_upload_id) if log.file_upload_id else None,
            'policy_id': str(log.policy_id) if log.policy_id else None,
            'session_id': log.session_id,
            'client_ip': log.client_ip,
            'user_agent': log.user_agent,
            'actor': log.actor,
            'metadata': log.metadata,
            'created_at': log.created_at.isoformat(),
        })


@api_view(['GET'])
def event_types(request):
    """
    Get list of available event types
    GET /api/audit/event-types/
    """
    return Response({
        'event_types': [
            {'value': choice[0], 'label': choice[1]}
            for choice in AuditLog.EventType.choices
        ]
    })


@api_view(['GET'])
def activity_timeline(request):
    """
    Get activity timeline for charts
    GET /api/audit/timeline/
    """
    from django.db.models import Count
    from django.db.models.functions import TruncHour, TruncDay
    
    hours = int(request.query_params.get('hours', 24))
    cutoff = timezone.now() - timedelta(hours=hours)
    
    # Group by hour if less than 48 hours, otherwise by day
    if hours <= 48:
        timeline = AuditLog.objects.filter(
            created_at__gte=cutoff
        ).annotate(
            period=TruncHour('created_at')
        ).values('period').annotate(
            count=Count('id')
        ).order_by('period')
    else:
        timeline = AuditLog.objects.filter(
            created_at__gte=cutoff
        ).annotate(
            period=TruncDay('created_at')
        ).values('period').annotate(
            count=Count('id')
        ).order_by('period')
    
    return Response({
        'timeline': [{
            'period': item['period'].isoformat(),
            'count': item['count']
        } for item in timeline]
    })
