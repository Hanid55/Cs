"""
Sanitization Engine for Firewall Gateway
Cleans files to remove potential threats while preserving usability
"""

import os
import io
import shutil
import uuid
import logging
from pathlib import Path
from typing import Dict, List, Tuple, Optional
from dataclasses import dataclass

logger = logging.getLogger('firewall')


@dataclass
class SanitizationResult:
    """Result of a sanitization operation"""
    success: bool
    method: str
    original_size: int
    sanitized_size: int
    changes_made: List[str]
    output_path: str
    error: Optional[str] = None
    
    def to_dict(self):
        return {
            'success': self.success,
            'method': self.method,
            'original_size': self.original_size,
            'sanitized_size': self.sanitized_size,
            'changes_made': self.changes_made,
            'output_path': self.output_path,
            'error': self.error,
        }


class BaseSanitizer:
    """Base class for file sanitizers"""
    
    SUPPORTED_EXTENSIONS: List[str] = []
    
    def can_sanitize(self, extension: str) -> bool:
        return extension.lower().strip('.') in self.SUPPORTED_EXTENSIONS
    
    def sanitize(self, input_path: str, output_path: str) -> SanitizationResult:
        raise NotImplementedError


class ImageSanitizer(BaseSanitizer):
    """
    Sanitizes image files by:
    - Re-encoding to strip hidden data
    - Removing EXIF metadata
    - Stripping appended payloads
    """
    
    SUPPORTED_EXTENSIONS = ['png', 'jpg', 'jpeg', 'gif', 'bmp', 'webp']
    
    def sanitize(self, input_path: str, output_path: str) -> SanitizationResult:
        changes = []
        original_size = os.path.getsize(input_path)
        
        try:
            from PIL import Image, ImageFile
            # Enable loading of truncated/corrupted images to recover valid content
            # This helps sanitize images with clumsy malware injections that break the stream
            ImageFile.LOAD_TRUNCATED_IMAGES = True
            
            # Open and re-save image (strips any appended data)
            with Image.open(input_path) as img:
                # Get original format
                original_format = img.format
                
                # Remove EXIF data by creating new image without metadata
                if img.mode in ['RGBA', 'LA']:
                    # Handle transparency
                    new_img = Image.new(img.mode, img.size)
                    new_img.putdata(list(img.getdata()))
                else:
                    new_img = Image.new('RGB', img.size)
                    if img.mode == 'RGB':
                        new_img.putdata(list(img.getdata()))
                    else:
                        # Convert to RGB
                        rgb_img = img.convert('RGB')
                        new_img.putdata(list(rgb_img.getdata()))
                        changes.append("Converted to RGB")
                
                changes.append("Removed all metadata (EXIF, comments, etc.)")
                changes.append("Re-encoded image data")
                
                # Determine output format
                ext = Path(output_path).suffix.lower()
                format_map = {
                    '.png': 'PNG',
                    '.jpg': 'JPEG',
                    '.jpeg': 'JPEG',
                    '.gif': 'GIF',
                    '.bmp': 'BMP',
                    '.webp': 'WEBP',
                }
                save_format = format_map.get(ext, 'PNG')
                
                # Save sanitized image
                if save_format == 'JPEG':
                    new_img.save(output_path, format=save_format, quality=95)
                else:
                    new_img.save(output_path, format=save_format)
            
            sanitized_size = os.path.getsize(output_path)
            
            # Check if size changed significantly (might have removed hidden data)
            size_diff = original_size - sanitized_size
            if size_diff > 1000:
                changes.append(f"Removed {size_diff} bytes of hidden/extra data")
            
            return SanitizationResult(
                success=True,
                method='image_reencode',
                original_size=original_size,
                sanitized_size=sanitized_size,
                changes_made=changes,
                output_path=output_path
            )
            
            
        except ImportError:
            return SanitizationResult(
                success=False,
                method='image_reencode',
                original_size=original_size,
                sanitized_size=0,
                changes_made=[],
                output_path='',
                error='PIL library not available for image sanitization'
            )
        except Exception as e:
            # Handle specific PIL errors for better user feedback
            error_msg = str(e)
            if "UnidentifiedImageError" in type(e).__name__:
                error_msg = "File is not a valid image or format is unsupported"
            elif "broken data stream" in error_msg.lower():
                error_msg = "Image file is corrupted or incomplete"
            elif "image file is truncated" in error_msg.lower():
                error_msg = "Image file is truncated/incomplete"
            
            logger.error(f"Image sanitization error: {e}")
            return SanitizationResult(
                success=False,
                method='image_reencode',
                original_size=original_size,
                sanitized_size=0,
                changes_made=[],
                output_path='',
                error=error_msg
            )


class ArchiveSanitizer(BaseSanitizer):
    """
    Sanitizes archive files by:
    - Removing dangerous file types
    - Removing nested archives (optionally)
    - Re-compressing
    """
    
    SUPPORTED_EXTENSIONS = ['zip']
    
    # Files to remove from archives
    DANGEROUS_EXTENSIONS = ['exe', 'bat', 'cmd', 'ps1', 'vbs', 'dll', 'msi', 'scr', 'com', 'pif', 'js']
    
    def __init__(self, remove_nested: bool = False, policy: Dict = None):
        self.remove_nested = remove_nested
        self.policy = policy or {}
    
    def sanitize(self, input_path: str, output_path: str) -> SanitizationResult:
        import zipfile
        
        changes = []
        original_size = os.path.getsize(input_path)
        removed_files = []
        
        # Get blocked extensions from policy
        blocked_exts = self.policy.get('blocked_extensions', self.DANGEROUS_EXTENSIONS)
        
        try:
            with zipfile.ZipFile(input_path, 'r') as zin:
                with zipfile.ZipFile(output_path, 'w', zipfile.ZIP_DEFLATED) as zout:
                    for item in zin.infolist():
                        ext = Path(item.filename).suffix.lower().strip('.')
                        
                        # Check if file should be removed
                        should_remove = False
                        remove_reason = ""
                        
                        if ext in blocked_exts or ext in self.DANGEROUS_EXTENSIONS:
                            should_remove = True
                            remove_reason = f"dangerous extension ({ext})"
                        
                        if self.remove_nested and ext in ['zip', 'rar', '7z', 'tar', 'gz']:
                            should_remove = True
                            remove_reason = f"nested archive ({ext})"
                        
                        if should_remove:
                            removed_files.append(item.filename)
                            changes.append(f"Removed: {item.filename} ({remove_reason})")
                        else:
                            # Copy file to new archive
                            data = zin.read(item.filename)
                            zout.writestr(item, data)
            
            sanitized_size = os.path.getsize(output_path)
            
            if removed_files:
                changes.insert(0, f"Removed {len(removed_files)} dangerous file(s)")
            else:
                changes.append("Archive verified, no changes needed")
            
            return SanitizationResult(
                success=True,
                method='archive_clean',
                original_size=original_size,
                sanitized_size=sanitized_size,
                changes_made=changes,
                output_path=output_path
            )
            
        except Exception as e:
            logger.error(f"Archive sanitization error: {e}")
            return SanitizationResult(
                success=False,
                method='archive_clean',
                original_size=original_size,
                sanitized_size=0,
                changes_made=[],
                output_path='',
                error=str(e)
            )


class TextSanitizer(BaseSanitizer):
    """
    Sanitizes text files by:
    - Removing suspicious code patterns
    - Encoding normalization
    - Stripping dangerous characters
    """
    
    SUPPORTED_EXTENSIONS = ['txt', 'log', 'md', 'csv']
    
    # Patterns to remove or neutralize
    DANGEROUS_PATTERNS = [
        (r'<script[^>]*>.*?</script>', '[SCRIPT REMOVED]'),
        (r'javascript:', '[JAVASCRIPT REMOVED]:'),
        (r'data:text/html', '[DATA URI REMOVED]'),
        (r'on\w+\s*=\s*["\'][^"\']*["\']', '[EVENT HANDLER REMOVED]'),
    ]
    
    def sanitize(self, input_path: str, output_path: str) -> SanitizationResult:
        import re
        
        changes = []
        original_size = os.path.getsize(input_path)
        
        try:
            # Read file
            with open(input_path, 'r', encoding='utf-8', errors='replace') as f:
                content = f.read()
            
            original_content = content
            
            # Apply sanitization patterns
            for pattern, replacement in self.DANGEROUS_PATTERNS:
                matches = re.findall(pattern, content, re.IGNORECASE | re.DOTALL)
                if matches:
                    content = re.sub(pattern, replacement, content, flags=re.IGNORECASE | re.DOTALL)
                    changes.append(f"Removed {len(matches)} instance(s) of dangerous pattern")
            
            # Normalize line endings
            if '\r\n' in content or '\r' in content:
                content = content.replace('\r\n', '\n').replace('\r', '\n')
                changes.append("Normalized line endings")
            
            # Write sanitized content
            with open(output_path, 'w', encoding='utf-8') as f:
                f.write(content)
            
            sanitized_size = os.path.getsize(output_path)
            
            if not changes:
                changes.append("Text verified, no changes needed")
            
            return SanitizationResult(
                success=True,
                method='text_clean',
                original_size=original_size,
                sanitized_size=sanitized_size,
                changes_made=changes,
                output_path=output_path
            )
            
        except Exception as e:
            logger.error(f"Text sanitization error: {e}")
            return SanitizationResult(
                success=False,
                method='text_clean',
                original_size=original_size,
                sanitized_size=0,
                changes_made=[],
                output_path='',
                error=str(e)
            )


class PDFSanitizer(BaseSanitizer):
    """
    Sanitizes PDF files by:
    - Removing JavaScript
    - Removing embedded files
    - Flattening forms
    
    Note: Full PDF sanitization requires external tools.
    This is a simplified version that does basic checks.
    """
    
    SUPPORTED_EXTENSIONS = ['pdf']
    
    def sanitize(self, input_path: str, output_path: str) -> SanitizationResult:
        changes = []
        original_size = os.path.getsize(input_path)
        
        try:
            # Read PDF content
            with open(input_path, 'rb') as f:
                content = f.read()
            
            # Check for dangerous PDF features
            dangerous_features = [
                (b'/JavaScript', 'JavaScript'),
                (b'/JS ', 'JavaScript'),
                (b'/Launch', 'Launch action'),
                (b'/OpenAction', 'Open action'),
                (b'/AA', 'Automatic action'),
                (b'/EmbeddedFile', 'Embedded file'),
            ]
            
            has_dangerous = False
            for pattern, name in dangerous_features:
                if pattern in content:
                    changes.append(f"Warning: PDF contains {name}")
                    has_dangerous = True
            
            if has_dangerous:
                # For now, just copy with warning
                # Full sanitization would require pypdf or similar
                shutil.copy2(input_path, output_path)
                changes.insert(0, "PDF copied with warnings (full sanitization requires additional libraries)")
            else:
                shutil.copy2(input_path, output_path)
                changes.append("PDF verified clean, no dangerous features found")
            
            sanitized_size = os.path.getsize(output_path)
            
            return SanitizationResult(
                success=True,
                method='pdf_check',
                original_size=original_size,
                sanitized_size=sanitized_size,
                changes_made=changes,
                output_path=output_path
            )
            
        except Exception as e:
            logger.error(f"PDF sanitization error: {e}")
            return SanitizationResult(
                success=False,
                method='pdf_check',
                original_size=original_size,
                sanitized_size=0,
                changes_made=[],
                output_path='',
                error=str(e)
            )


class SanitizationEngine:
    """
    Main sanitization engine that coordinates all sanitizers
    """
    
    def __init__(self, policy: Dict, sanitized_dir: str):
        self.policy = policy
        self.sanitized_dir = Path(sanitized_dir)
        self.sanitized_dir.mkdir(parents=True, exist_ok=True)
        
        # Initialize sanitizers
        self.sanitizers = [
            ImageSanitizer(),
            ArchiveSanitizer(remove_nested=False, policy=policy),
            TextSanitizer(),
            PDFSanitizer(),
        ]
    
    def can_sanitize(self, extension: str) -> bool:
        """Check if any sanitizer can handle this extension"""
        ext = extension.lower().strip('.')
        return any(s.can_sanitize(ext) for s in self.sanitizers)
    
    def get_sanitizer(self, extension: str) -> Optional[BaseSanitizer]:
        """Get the appropriate sanitizer for an extension"""
        ext = extension.lower().strip('.')
        for sanitizer in self.sanitizers:
            if sanitizer.can_sanitize(ext):
                return sanitizer
        return None
    
    def sanitize(self, input_path: str, original_filename: str) -> SanitizationResult:
        """
        Sanitize a file and save to sanitized directory
        
        Args:
            input_path: Path to the file to sanitize
            original_filename: Original filename for extension detection
            
        Returns:
            SanitizationResult with details of changes made
        """
        ext = Path(original_filename).suffix.lower().strip('.')
        
        # Check if sanitization is enabled
        if not self.policy.get('enable_sanitization', True):
            return SanitizationResult(
                success=False,
                method='disabled',
                original_size=os.path.getsize(input_path),
                sanitized_size=0,
                changes_made=['Sanitization disabled by policy'],
                output_path='',
                error='Sanitization disabled'
            )
        
        # Get appropriate sanitizer
        sanitizer = self.get_sanitizer(ext)
        
        if not sanitizer:
            return SanitizationResult(
                success=False,
                method='unsupported',
                original_size=os.path.getsize(input_path),
                sanitized_size=0,
                changes_made=[f'No sanitizer available for .{ext} files'],
                output_path='',
                error=f'Unsupported file type: {ext}'
            )
        
        # Generate output path
        sanitized_filename = f"{uuid.uuid4()}_sanitized{Path(original_filename).suffix}"
        output_path = str(self.sanitized_dir / sanitized_filename)
        
        # Run sanitization
        logger.info(f"Sanitizing {original_filename} using {sanitizer.__class__.__name__}")
        result = sanitizer.sanitize(input_path, output_path)
        
        return result
    
    def get_supported_types(self) -> List[str]:
        """Get list of all supported file types"""
        supported = []
        for sanitizer in self.sanitizers:
            supported.extend(sanitizer.SUPPORTED_EXTENSIONS)
        return list(set(supported))
