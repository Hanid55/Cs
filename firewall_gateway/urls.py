"""
URL configuration for firewall_gateway project.
"""

from django.contrib import admin
from django.urls import path, include
from rest_framework.routers import DefaultRouter

from core.views import FileUploadViewSet, dashboard_stats, recent_threats
from policy.views import SecurityPolicyViewSet, PolicyProfileViewSet
from audit.views import AuditLogViewSet, event_types, activity_timeline

# Create router
router = DefaultRouter()
router.register(r'files', FileUploadViewSet, basename='files')
router.register(r'policies', SecurityPolicyViewSet, basename='policies')
router.register(r'profiles', PolicyProfileViewSet, basename='profiles')
router.register(r'audit', AuditLogViewSet, basename='audit')

urlpatterns = [
    path('admin/', admin.site.urls),
    
    # API routes
    path('api/', include(router.urls)),
    
    # Dashboard endpoints
    path('api/dashboard/', dashboard_stats, name='dashboard-stats'),
    path('api/dashboard/threats/', recent_threats, name='recent-threats'),
    
    # Audit endpoints
    path('api/audit/event-types/', event_types, name='event-types'),
    path('api/audit/timeline/', activity_timeline, name='activity-timeline'),
]
