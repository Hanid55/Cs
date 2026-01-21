"""
Django settings for firewall_gateway project.
Configurable Intelligent Firewall & File Sanitization Gateway
"""

from pathlib import Path
import os

# Build paths inside the project like this: BASE_DIR / 'subdir'.
BASE_DIR = Path(__file__).resolve().parent.parent

# SECURITY WARNING: keep the secret key used in production secret!
SECRET_KEY = 'django-insecure-fw-gateway-dev-key-change-in-production'

# SECURITY WARNING: don't run with debug turned on in production!
DEBUG = True

ALLOWED_HOSTS = ['localhost', '127.0.0.1']

# Application definition
INSTALLED_APPS = [
    'django.contrib.admin',
    'django.contrib.auth',
    'django.contrib.contenttypes',
    'django.contrib.sessions',
    'django.contrib.messages',
    'django.contrib.staticfiles',
    # Third-party apps
    'rest_framework',
    'corsheaders',
    # Local apps
    'core',
    'policy',
    'scanner',
    'sanitizer',
    'audit',
]

MIDDLEWARE = [
    'corsheaders.middleware.CorsMiddleware',
    'django.middleware.security.SecurityMiddleware',
    'django.contrib.sessions.middleware.SessionMiddleware',
    'django.middleware.common.CommonMiddleware',
    'django.middleware.csrf.CsrfViewMiddleware',
    'django.contrib.auth.middleware.AuthenticationMiddleware',
    'django.contrib.messages.middleware.MessageMiddleware',
    'django.middleware.clickjacking.XFrameOptionsMiddleware',
]

ROOT_URLCONF = 'firewall_gateway.urls'

TEMPLATES = [
    {
        'BACKEND': 'django.template.backends.django.DjangoTemplates',
        'DIRS': [],
        'APP_DIRS': True,
        'OPTIONS': {
            'context_processors': [
                'django.template.context_processors.debug',
                'django.template.context_processors.request',
                'django.contrib.auth.context_processors.auth',
                'django.contrib.messages.context_processors.messages',
            ],
        },
    },
]

WSGI_APPLICATION = 'firewall_gateway.wsgi.application'

# Database
DATABASES = {
    'default': {
        'ENGINE': 'django.db.backends.sqlite3',
        'NAME': BASE_DIR / 'db.sqlite3',
    }
}

# Password validation
AUTH_PASSWORD_VALIDATORS = [
    {'NAME': 'django.contrib.auth.password_validation.UserAttributeSimilarityValidator'},
    {'NAME': 'django.contrib.auth.password_validation.MinimumLengthValidator'},
    {'NAME': 'django.contrib.auth.password_validation.CommonPasswordValidator'},
    {'NAME': 'django.contrib.auth.password_validation.NumericPasswordValidator'},
]

# Internationalization
LANGUAGE_CODE = 'en-us'
TIME_ZONE = 'UTC'
USE_I18N = True
USE_TZ = True

# Static files (CSS, JavaScript, Images)
STATIC_URL = 'static/'

# Default primary key field type
DEFAULT_AUTO_FIELD = 'django.db.models.BigAutoField'

# REST Framework settings
REST_FRAMEWORK = {
    'DEFAULT_PERMISSION_CLASSES': [
        'rest_framework.permissions.AllowAny',
    ],
    'DEFAULT_PAGINATION_CLASS': 'rest_framework.pagination.PageNumberPagination',
    'PAGE_SIZE': 20,
}

# CORS settings
CORS_ALLOW_ALL_ORIGINS = True  # For development only
CORS_EXPOSE_HEADERS = ['Content-Disposition']  # Allow frontend to read download filename

# ============================================
# FIREWALL GATEWAY CONFIGURATION
# ============================================

# Storage directories (isolated from MEDIA_ROOT for security)
STORAGE_DIR = BASE_DIR / 'storage'
UPLOAD_DIR = STORAGE_DIR / 'uploads'
QUARANTINE_DIR = STORAGE_DIR / 'quarantine'
SANITIZED_DIR = STORAGE_DIR / 'sanitized'
TEMP_DIR = STORAGE_DIR / 'temp'

# Ensure directories exist
for dir_path in [STORAGE_DIR, UPLOAD_DIR, QUARANTINE_DIR, SANITIZED_DIR, TEMP_DIR]:
    dir_path.mkdir(parents=True, exist_ok=True)

# Default security policy (can be overridden via UI)
DEFAULT_SECURITY_POLICY = {
    'max_file_size_mb': 10,
    'allowed_extensions': ['png', 'jpg', 'jpeg', 'gif', 'pdf', 'doc', 'docx', 'txt', 'zip'],
    'blocked_extensions': ['exe', 'bat', 'ps1', 'cmd', 'vbs', 'js', 'msi', 'dll'],
    'allowed_mime_types': [
        'image/png', 'image/jpeg', 'image/gif',
        'application/pdf', 'application/zip',
        'text/plain', 'application/msword',
        'application/vnd.openxmlformats-officedocument.wordprocessingml.document'
    ],
    'enable_file_id_scan': True,
    'enable_archive_scan': True,
    'enable_code_scan': True,
    'enable_stego_scan': True,
    'enable_signature_scan': True,
    'enable_sanitization': True,
    'auto_block_threshold': 0.8,
    'auto_sanitize_threshold': 0.4,
    'decision_mode': 'auto',  # 'auto' or 'manual'
    'max_archive_depth': 3,
    'upload_rate_limit': 10,  # uploads per minute per session
    'rate_limit_window_seconds': 60,
}

# Scanner timeouts (seconds)
SCANNER_TIMEOUT = 30
ARCHIVE_MAX_SIZE_MB = 50
ARCHIVE_MAX_FILES = 100

# Suspicious patterns for code scanning
SUSPICIOUS_PATTERNS = {
    'python': [
        r'\beval\s*\(',
        r'\bexec\s*\(',
        r'\b__import__\s*\(',
        r'\bos\.system\s*\(',
        r'\bsubprocess\.',
        r'\bbase64\.b64decode\s*\(',
    ],
    'javascript': [
        r'\beval\s*\(',
        r'\bFunction\s*\(',
        r'\bdocument\.write\s*\(',
        r'\bwindow\.location\s*=',
    ],
    'general': [
        r'powershell',
        r'cmd\.exe',
        r'<script[^>]*>',
    ]
}

# Known malicious hashes (demo set)
MALICIOUS_HASHES = []

# Logging configuration
LOGGING = {
    'version': 1,
    'disable_existing_loggers': False,
    'formatters': {
        'verbose': {
            'format': '{levelname} {asctime} {module} {message}',
            'style': '{',
        },
    },
    'handlers': {
        'file': {
            'level': 'INFO',
            'class': 'logging.FileHandler',
            'filename': BASE_DIR / 'firewall_gateway.log',
            'formatter': 'verbose',
        },
        'console': {
            'level': 'DEBUG',
            'class': 'logging.StreamHandler',
            'formatter': 'verbose',
        },
    },
    'loggers': {
        'firewall': {
            'handlers': ['file', 'console'],
            'level': 'DEBUG',
            'propagate': True,
        },
    },
}
