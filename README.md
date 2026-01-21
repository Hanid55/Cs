# Configurable Intelligent Firewall & File Sanitization Gateway

A full-stack security application that intercepts file uploads, applies policy-driven security controls, scans files for malicious content, and sanitizes files when allowed.

## Features

### Firewall Capabilities
- **File Upload Interception** - All uploads go through security pipeline
- **MIME/Extension Mismatch Detection** - Detects disguised files
- **File Size Limits** - Configurable per-policy
- **Rate Limiting** - Prevent abuse with session-based limits
- **Hash Blacklist** - Known malicious file detection

### Scanner Pipeline
1. **File Identification** - MIME type detection, extension validation
2. **Archive Scanner** - ZIP inspection, zip bomb detection
3. **Static Code Analysis** - Detect suspicious patterns in Python, JavaScript, PHP
4. **Steganography Detection** - Detect hidden data in images
5. **Signature Scanner** - Pattern matching for known threats

### Sanitization Engine
- **Image Sanitization** - Re-encode, strip metadata, remove appended data
- **Archive Sanitization** - Remove dangerous files from ZIP archives
- **Text Sanitization** - Remove scripts and dangerous patterns
- **PDF Analysis** - Detect JavaScript, embedded files, macros

### Decision Engine
- **Automatic Mode** - System decides based on risk score
- **Manual Mode** - All flagged files go to admin review
- **Hybrid Mode** - High-risk files require manual approval

## Tech Stack

- **Backend**: Django + Django REST Framework
- **Frontend**: React + Vite
- **Database**: SQLite (development)
- **Styling**: Custom CSS with glassmorphism design

## Project Structure

```
CS project/
├── firewall_gateway/      # Django settings
├── core/                  # Main app - file uploads, processing
├── policy/               # Security policies
├── scanner/              # Scanner pipeline
├── sanitizer/            # Sanitization engine
├── audit/                # Audit logging
├── storage/              # File storage
│   ├── uploads/          # Allowed files
│   ├── quarantine/       # Blocked/suspicious files
│   ├── sanitized/        # Sanitized versions
│   └── temp/             # Temporary processing
└── frontend/             # React application
```

## Quick Start

### Backend Setup
```bash
cd "CS project"
pip install django djangorestframework python-magic-bin pillow django-cors-headers

# Run migrations
python manage.py migrate

# Create default policy
python manage.py shell -c "
from policy.models import SecurityPolicy, PolicyProfile
PolicyProfile.create_default_profiles()
SecurityPolicy.objects.create(name='Default', is_active=True)
"

# Start server
python manage.py runserver
```

### Frontend Setup
```bash
cd frontend
npm install
npm run dev
```

### Access
- **Frontend**: http://localhost:5173
- **Backend API**: http://localhost:8000/api/
- **Admin**: http://localhost:8000/admin/

## API Endpoints

### Files
- `POST /api/files/` - Upload file for scanning
- `GET /api/files/` - List all files
- `GET /api/files/{id}/` - Get file details
- `GET /api/files/pending/` - Get files pending review
- `POST /api/files/{id}/decide/` - Make manual decision
- `GET /api/files/{id}/download/` - Download file

### Dashboard
- `GET /api/dashboard/` - Get statistics
- `GET /api/dashboard/threats/` - Get recent threats

### Policies
- `GET /api/policies/` - List policies
- `GET /api/policies/active/` - Get active policy
- `PUT /api/policies/{id}/` - Update policy
- `POST /api/policies/{id}/activate/` - Activate policy

### Profiles
- `GET /api/profiles/` - List profiles (Strict, Balanced, Permissive)
- `POST /api/profiles/{id}/apply/` - Apply profile to active policy

### Audit
- `GET /api/audit/` - Get audit logs
- `GET /api/audit/timeline/` - Get activity timeline

## Security Policy Configuration

```json
{
  "max_file_size_mb": 10,
  "allowed_extensions": ["png", "jpg", "pdf", "zip"],
  "blocked_extensions": ["exe", "bat", "ps1"],
  "enable_file_id_scan": true,
  "enable_archive_scan": true,
  "enable_code_scan": true,
  "enable_stego_scan": true,
  "enable_signature_scan": true,
  "enable_sanitization": true,
  "auto_block_threshold": 0.8,
  "auto_sanitize_threshold": 0.4,
  "decision_mode": "auto"
}
```

## Test Files

Create test files to validate the system:

1. **Clean Image** - Any normal PNG/JPG
2. **Stego Image** - Image with appended ZIP data
3. **Malicious ZIP** - ZIP containing .exe file
4. **Python Script** - Contains eval() or exec()
5. **Large File** - Exceeds size limit

## Security Considerations

- Files are stored outside web-accessible directories
- UUIDs used for storage filenames
- All scans run with timeouts
- Temporary files cleaned up
- Comprehensive audit logging
- No real malware used - demo patterns only

## License

Educational project - MIT License
