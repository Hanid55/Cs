# Firewall Gateway Deployment Guide

## Project Structure

This project has two parts that need separate hosting:

1. **Frontend** (React/Vite) → Deploy to **Vercel**
2. **Backend** (Django) → Deploy to **Railway**, **Render**, or a VPS

---

## Frontend Deployment (Vercel)

### Prerequisites
- Vercel account (free tier available)
- Git repository (GitHub, GitLab, or Bitbucket)

### Steps

1. **Push frontend to Git**
   ```bash
   cd frontend
   git init
   git add .
   git commit -m "Initial commit"
   git remote add origin YOUR_REPO_URL
   git push -u origin main
   ```

2. **Connect to Vercel**
   - Go to [vercel.com](https://vercel.com)
   - Click "New Project"
   - Import your Git repository
   - Select the `frontend` directory as root

3. **Configure Build Settings**
   - Framework Preset: Vite
   - Build Command: `npm run build`
   - Output Directory: `dist`

4. **Set Environment Variables**
   In Vercel Dashboard → Settings → Environment Variables:
   ```
   VITE_API_URL = https://your-backend-url.com/api
   ```

5. **Deploy**
   - Click "Deploy"
   - Wait for build to complete

---

## Backend Deployment Options

### Option 1: Railway (Recommended - Easy)

1. Push Django project to Git
2. Go to [railway.app](https://railway.app)
3. Create new project → Deploy from GitHub
4. Add PostgreSQL database
5. Set environment variables:
   ```
   SECRET_KEY=your-secret-key
   DEBUG=False
   ALLOWED_HOSTS=your-app.railway.app
   DATABASE_URL=auto-filled-by-railway
   ```

### Option 2: Render

1. Go to [render.com](https://render.com)
2. Create Web Service from Git
3. Add PostgreSQL database
4. Configure environment variables

### Option 3: Self-Hosted VPS

1. Set up Ubuntu/Debian server
2. Install Python, Nginx, PostgreSQL
3. Configure Gunicorn + Nginx
4. Set up SSL with Let's Encrypt

---

## Backend Configuration for Production

### 1. Update `settings.py`

```python
import os
from pathlib import Path

# Security
DEBUG = os.environ.get('DEBUG', 'False') == 'True'
SECRET_KEY = os.environ.get('SECRET_KEY', 'change-me-in-production')
ALLOWED_HOSTS = os.environ.get('ALLOWED_HOSTS', 'localhost').split(',')

# CORS - Allow your Vercel domain
CORS_ALLOWED_ORIGINS = [
    os.environ.get('FRONTEND_URL', 'http://localhost:5173'),
]

# Database (use PostgreSQL for production)
if os.environ.get('DATABASE_URL'):
    import dj_database_url
    DATABASES = {'default': dj_database_url.config()}
```

### 2. Create `requirements.txt` for production
```
django
djangorestframework
django-cors-headers
python-magic-bin
pillow
gunicorn
dj-database-url
psycopg2-binary
whitenoise
```

### 3. Add `Procfile` for Railway/Heroku
```
web: gunicorn firewall_gateway.wsgi --log-file -
release: python manage.py migrate
```

---

## Testing Production Build Locally

### Frontend
```bash
cd frontend
npm run build
npm run preview
```

### Backend with production settings
```bash
DEBUG=False python manage.py runserver
```

---

## Notes

- **File Storage**: For production, consider using cloud storage (AWS S3, Cloudinary) instead of local filesystem
- **Database**: Use PostgreSQL for production instead of SQLite
- **HTTPS**: Both frontend and backend should use HTTPS in production
- **CORS**: Ensure backend CORS settings allow your Vercel domain
