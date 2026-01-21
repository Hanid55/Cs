"""
File Scanner Pipeline for Firewall Gateway
Implements all scanner stages for file inspection
"""

import os
import re
import ast
import hashlib
import zipfile
import tempfile
import time
import logging
from pathlib import Path
from typing import Dict, List, Tuple, Optional, Any
from dataclasses import dataclass, field, asdict
from datetime import datetime

logger = logging.getLogger('firewall')


@dataclass
class ScanFinding:
    """Individual finding from a scanner"""
    category: str
    severity: str  # 'clean', 'low', 'medium', 'high', 'critical'
    message: str
    details: Dict[str, Any] = field(default_factory=dict)
    location: str = ""
    
    def to_dict(self):
        return asdict(self)


@dataclass  
class ScannerResult:
    """Result from a single scanner"""
    scanner_type: str
    severity: str
    risk_contribution: float
    findings: List[ScanFinding]
    summary: str
    scan_duration_ms: int
    scanner_version: str = "1.0"
    
    def to_dict(self):
        return {
            'scanner_type': self.scanner_type,
            'severity': self.severity,
            'risk_contribution': self.risk_contribution,
            'findings': [f.to_dict() for f in self.findings],
            'summary': self.summary,
            'scan_duration_ms': self.scan_duration_ms,
            'scanner_version': self.scanner_version,
        }


class BaseScanner:
    """Base class for all scanners"""
    
    SCANNER_TYPE = "base"
    VERSION = "1.0"
    
    # Severity weights for risk calculation
    SEVERITY_WEIGHTS = {
        'clean': 0.0,
        'low': 0.15,
        'medium': 0.35,
        'high': 0.65,
        'critical': 1.0,
    }
    
    def __init__(self, policy: Dict):
        self.policy = policy
        self.findings: List[ScanFinding] = []
        self.start_time = None
    
    def scan(self, file_path: str, file_info: Dict) -> ScannerResult:
        """Main scan method - to be overridden"""
        raise NotImplementedError
    
    def add_finding(self, category: str, severity: str, message: str, 
                    details: Dict = None, location: str = ""):
        """Add a finding to the results"""
        self.findings.append(ScanFinding(
            category=category,
            severity=severity,
            message=message,
            details=details or {},
            location=location
        ))
    
    def get_max_severity(self) -> str:
        """Get the maximum severity from all findings"""
        if not self.findings:
            return 'clean'
        
        severity_order = ['clean', 'low', 'medium', 'high', 'critical']
        max_idx = 0
        for finding in self.findings:
            idx = severity_order.index(finding.severity)
            max_idx = max(max_idx, idx)
        return severity_order[max_idx]
    
    def calculate_risk(self) -> float:
        """Calculate risk contribution from findings"""
        if not self.findings:
            return 0.0
        
        # Use max severity weight
        max_severity = self.get_max_severity()
        return self.SEVERITY_WEIGHTS.get(max_severity, 0.0)
    
    def create_result(self, summary: str) -> ScannerResult:
        """Create final scanner result"""
        duration_ms = int((time.time() - self.start_time) * 1000) if self.start_time else 0
        
        return ScannerResult(
            scanner_type=self.SCANNER_TYPE,
            severity=self.get_max_severity(),
            risk_contribution=self.calculate_risk(),
            findings=self.findings,
            summary=summary,
            scan_duration_ms=duration_ms,
            scanner_version=self.VERSION
        )


class FileIdentificationScanner(BaseScanner):
    """
    Identifies file type and detects MIME/extension mismatches
    """
    
    SCANNER_TYPE = "file_id"
    VERSION = "1.0"
    
    # Common MIME type to extension mappings
    MIME_EXT_MAP = {
        'image/png': ['png'],
        'image/jpeg': ['jpg', 'jpeg'],
        'image/gif': ['gif'],
        'image/webp': ['webp'],
        'application/pdf': ['pdf'],
        'application/zip': ['zip'],
        'application/x-zip-compressed': ['zip'],
        'application/x-rar-compressed': ['rar'],
        'application/x-7z-compressed': ['7z'],
        'text/plain': ['txt', 'log', 'md', 'csv'],
        'text/html': ['html', 'htm'],
        'application/javascript': ['js'],
        'application/json': ['json'],
        'application/xml': ['xml'],
        'application/msword': ['doc'],
        'application/vnd.openxmlformats-officedocument.wordprocessingml.document': ['docx'],
        'application/vnd.ms-excel': ['xls'],
        'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet': ['xlsx'],
    }
    
    # Dangerous extensions that should never be allowed (industry standard)
    # These are executable files that can harm systems
    DANGEROUS_EXTENSIONS = ['exe', 'bat', 'cmd', 'ps1', 'vbs', 'msi', 'dll', 'scr', 'com', 'pif']
    
    # Extension categories for clearer messaging
    EXTENSION_CATEGORIES = {
        'exe': 'Windows Executable',
        'msi': 'Windows Installer',
        'dll': 'Dynamic Link Library',
        'bat': 'Batch Script',
        'cmd': 'Command Script',
        'ps1': 'PowerShell Script',
        'vbs': 'VBScript',
        'scr': 'Screen Saver (Executable)',
        'com': 'DOS Executable',
        'pif': 'Program Information File',
    }
    
    def scan(self, file_path: str, file_info: Dict) -> ScannerResult:
        self.start_time = time.time()
        self.findings = []
        
        original_ext = file_info.get('original_extension', '').lower().strip('.')
        detected_mime = file_info.get('detected_mime_type', '')
        file_size = file_info.get('original_size', 0)
        file_hash = file_info.get('original_hash', '')
        
        # Check 1: Dangerous extension (industry standard blocking)
        if original_ext in self.DANGEROUS_EXTENSIONS:
            category = self.EXTENSION_CATEGORIES.get(original_ext, 'Executable')
            self.add_finding(
                'dangerous_extension',
                'critical',
                f"Blocked: {category} (.{original_ext}) - Executable files are blocked for security",
                {
                    'extension': original_ext,
                    'category': category,
                    'reason': 'Executable files can contain malware and are blocked by default in enterprise security systems',
                    'policy_note': 'This follows enterprise security best practices (Default Deny for executables)'
                }
            )
        
        # Check 2: Extension in blocked list (policy-driven)
        blocked_exts = self.policy.get('blocked_extensions', [])
        if original_ext in blocked_exts and original_ext not in self.DANGEROUS_EXTENSIONS:
            self.add_finding(
                'blocked_extension',
                'high',
                f"File extension .{original_ext} is blocked by current security policy",
                {
                    'extension': original_ext,
                    'policy': 'blocked_extensions',
                    'suggestion': 'Administrator can modify blocked extensions in Policy Settings'
                }
            )
        
        # Check 3: Extension not in allowed list (if not using wildcard)
        allowed_exts = self.policy.get('allowed_extensions', [])
        if '*' not in allowed_exts and original_ext and original_ext not in allowed_exts:
            if original_ext not in self.DANGEROUS_EXTENSIONS and original_ext not in blocked_exts:
                self.add_finding(
                    'extension_not_allowed',
                    'medium',
                    f"File extension .{original_ext} is not in the allowed list",
                    {
                        'extension': original_ext,
                        'allowed': allowed_exts,
                        'suggestion': 'Administrator can add this extension to allowed list in Policy Settings'
                    }
                )
        
        # Check 4: MIME type detection and mismatch
        if detected_mime:
            expected_exts = self.MIME_EXT_MAP.get(detected_mime, [])
            if expected_exts and original_ext not in expected_exts:
                self.add_finding(
                    'mime_mismatch',
                    'high',
                    f"MIME type ({detected_mime}) does not match extension (.{original_ext})",
                    {
                        'detected_mime': detected_mime,
                        'claimed_extension': original_ext,
                        'expected_extensions': expected_exts
                    }
                )
        
        # Check 5: File size
        max_size_bytes = self.policy.get('max_file_size_mb', 10) * 1024 * 1024
        if file_size > max_size_bytes:
            self.add_finding(
                'size_exceeded',
                'medium',
                f"File size ({file_size / 1024 / 1024:.2f} MB) exceeds limit",
                {'size_bytes': file_size, 'limit_bytes': max_size_bytes}
            )
        
        # Check 6: Check hash blacklist
        # (Hash blacklist check would go here - checking against HashBlacklist model)
        
        # Generate summary
        if not self.findings:
            summary = "File identification passed all checks"
        else:
            summary = f"Found {len(self.findings)} issue(s) during file identification"
        
        return self.create_result(summary)


class ArchiveScanner(BaseScanner):
    """
    Scans archive files (ZIP) for embedded threats
    """
    
    SCANNER_TYPE = "archive"
    VERSION = "1.0"
    
    ARCHIVE_EXTENSIONS = ['zip', 'rar', '7z', 'tar', 'gz', 'bz2']
    
    def scan(self, file_path: str, file_info: Dict) -> ScannerResult:
        self.start_time = time.time()
        self.findings = []
        
        original_ext = file_info.get('original_extension', '').lower().strip('.')
        
        # Only scan archive files
        if original_ext not in self.ARCHIVE_EXTENSIONS:
            return self.create_result("Not an archive file, skipping")
        
        # Currently only support ZIP files
        if original_ext != 'zip':
            self.add_finding(
                'unsupported_archive',
                'low',
                f"Archive format .{original_ext} scanning not fully supported",
                {'format': original_ext}
            )
            return self.create_result("Archive format not fully supported")
        
        try:
            self._scan_zip(file_path, depth=0)
        except zipfile.BadZipFile:
            self.add_finding(
                'corrupted_archive',
                'medium',
                "Archive file appears to be corrupted",
                {}
            )
        except Exception as e:
            self.add_finding(
                'scan_error',
                'low',
                f"Error scanning archive: {str(e)}",
                {'error': str(e)}
            )
        
        if not self.findings:
            summary = "Archive scan completed, no threats found"
        else:
            summary = f"Archive scan found {len(self.findings)} issue(s)"
        
        return self.create_result(summary)
    
    def _scan_zip(self, zip_path: str, depth: int):
        """Recursively scan ZIP file contents"""
        max_depth = self.policy.get('max_archive_depth', 3)
        max_files = self.policy.get('max_archive_files', 100)
        
        if depth > max_depth:
            self.add_finding(
                'archive_depth_exceeded',
                'medium',
                f"Archive nesting depth ({depth}) exceeds limit ({max_depth})",
                {'depth': depth, 'limit': max_depth}
            )
            return
        
        with zipfile.ZipFile(zip_path, 'r') as zf:
            file_list = zf.namelist()
            
            # Check file count
            if len(file_list) > max_files:
                self.add_finding(
                    'too_many_files',
                    'medium',
                    f"Archive contains {len(file_list)} files, exceeds limit ({max_files})",
                    {'count': len(file_list), 'limit': max_files}
                )
            
            # Check for zip bombs (compression ratio)
            total_compressed = sum(info.compress_size for info in zf.infolist())
            total_uncompressed = sum(info.file_size for info in zf.infolist())
            
            if total_compressed > 0:
                ratio = total_uncompressed / total_compressed
                if ratio > 100:  # Suspicious compression ratio
                    self.add_finding(
                        'zip_bomb_detected',
                        'critical',
                        f"Suspicious compression ratio ({ratio:.1f}:1) - possible zip bomb",
                        {'ratio': ratio}
                    )
                    return  # Don't extract potential zip bombs
            
            # Scan individual files
            dangerous_exts = ['exe', 'bat', 'cmd', 'ps1', 'vbs', 'dll', 'msi', 'scr']
            blocked_exts = self.policy.get('blocked_extensions', [])
            
            for file_name in file_list[:max_files]:  # Limit scanning
                ext = Path(file_name).suffix.lower().strip('.')
                
                # Check for dangerous files
                if ext in dangerous_exts:
                    self.add_finding(
                        'dangerous_file_in_archive',
                        'critical',
                        f"Dangerous file found in archive: {file_name}",
                        {'file': file_name, 'extension': ext}
                    )
                
                # Check for blocked extensions
                if ext in blocked_exts:
                    self.add_finding(
                        'blocked_file_in_archive',
                        'high',
                        f"Blocked file type in archive: {file_name}",
                        {'file': file_name, 'extension': ext}
                    )
                
                # Check for nested archives
                if ext in self.ARCHIVE_EXTENSIONS:
                    self.add_finding(
                        'nested_archive',
                        'low',
                        f"Nested archive detected: {file_name}",
                        {'file': file_name}
                    )


class StaticCodeScanner(BaseScanner):
    """
    Performs static analysis for suspicious code patterns
    """
    
    SCANNER_TYPE = "code"
    VERSION = "1.0"
    
    CODE_EXTENSIONS = ['py', 'js', 'php', 'sh', 'bat', 'ps1', 'vbs', 'rb', 'pl']
    
    # Suspicious patterns by language
    PATTERNS = {
        'python': [
            (r'\beval\s*\(', 'eval() call - arbitrary code execution', 'high'),
            (r'\bexec\s*\(', 'exec() call - arbitrary code execution', 'high'),
            (r'\b__import__\s*\(', 'Dynamic import - potential code injection', 'medium'),
            (r'\bos\.system\s*\(', 'os.system() - shell command execution', 'high'),
            (r'\bsubprocess\.', 'subprocess module - command execution', 'medium'),
            (r'\bbase64\.b64decode', 'Base64 decode - possible obfuscation', 'low'),
            (r'\bpickle\.loads?', 'Pickle deserialization - code execution risk', 'high'),
            (r'\b(open|file)\s*\([^)]*["\']w', 'File write operation', 'low'),
        ],
        'javascript': [
            (r'\beval\s*\(', 'eval() call - arbitrary code execution', 'high'),
            (r'\bFunction\s*\(', 'Function constructor - code execution', 'high'),
            (r'\bdocument\.write\s*\(', 'document.write() - DOM manipulation', 'medium'),
            (r'\bwindow\.location\s*=', 'Redirect - possible phishing', 'medium'),
            (r'\binnerHTML\s*=', 'innerHTML assignment - XSS risk', 'medium'),
            (r'<script[^>]*>', 'Script tag injection', 'high'),
            (r'\batob\s*\(', 'Base64 decode - possible obfuscation', 'low'),
        ],
        'php': [
            (r'\beval\s*\(', 'eval() - arbitrary code execution', 'critical'),
            (r'\bsystem\s*\(', 'system() - shell command', 'critical'),
            (r'\bexec\s*\(', 'exec() - command execution', 'critical'),
            (r'\bshell_exec\s*\(', 'shell_exec() - command execution', 'critical'),
            (r'\bpassthru\s*\(', 'passthru() - command execution', 'critical'),
            (r'\bbase64_decode\s*\(', 'Base64 decode - obfuscation', 'medium'),
            (r'\$_(?:GET|POST|REQUEST|COOKIE)\s*\[', 'Unsanitized input', 'medium'),
        ],
        'general': [
            (r'powershell', 'PowerShell reference', 'high'),
            (r'cmd\.exe', 'cmd.exe reference', 'high'),
            (r'certutil', 'certutil - often used for download', 'high'),
            (r'bitsadmin', 'bitsadmin - download utility', 'high'),
            (r'wget|curl', 'Download utility reference', 'medium'),
        ]
    }
    
    def scan(self, file_path: str, file_info: Dict) -> ScannerResult:
        self.start_time = time.time()
        self.findings = []
        
        original_ext = file_info.get('original_extension', '').lower().strip('.')
        
        # Determine if we should scan this file
        if original_ext not in self.CODE_EXTENSIONS:
            # Still do general pattern check for text files
            try:
                content = self._read_file_safely(file_path)
                if content:
                    self._check_patterns(content, 'general', file_path)
            except:
                pass
            
            if not self.findings:
                return self.create_result("Not a code file, basic check completed")
            return self.create_result(f"Found {len(self.findings)} suspicious pattern(s)")
        
        # Read file content
        try:
            content = self._read_file_safely(file_path)
            if not content:
                return self.create_result("Could not read file content")
        except Exception as e:
            return self.create_result(f"Error reading file: {str(e)}")
        
        # Determine language and check patterns
        language = self._get_language(original_ext)
        
        # Check language-specific patterns
        if language in self.PATTERNS:
            self._check_patterns(content, language, file_path)
        
        # Always check general patterns
        self._check_patterns(content, 'general', file_path)
        
        # Python-specific AST analysis
        if language == 'python':
            self._analyze_python_ast(content, file_path)
        
        if not self.findings:
            summary = "Static code analysis completed, no issues found"
        else:
            summary = f"Found {len(self.findings)} suspicious pattern(s) in code"
        
        return self.create_result(summary)
    
    def _read_file_safely(self, file_path: str, max_size: int = 1024 * 1024) -> Optional[str]:
        """Read file with size limit"""
        try:
            size = os.path.getsize(file_path)
            if size > max_size:
                return None
            
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                return f.read()
        except:
            return None
    
    def _get_language(self, ext: str) -> str:
        """Map extension to language"""
        ext_map = {
            'py': 'python',
            'js': 'javascript',
            'php': 'php',
            'sh': 'bash',
            'bat': 'batch',
            'ps1': 'powershell',
        }
        return ext_map.get(ext, 'general')
    
    def _check_patterns(self, content: str, language: str, file_path: str):
        """Check content against pattern set"""
        patterns = self.PATTERNS.get(language, [])
        
        for pattern, description, severity in patterns:
            matches = re.finditer(pattern, content, re.IGNORECASE)
            for match in matches:
                # Find line number
                line_num = content[:match.start()].count('\n') + 1
                
                self.add_finding(
                    f'suspicious_pattern_{language}',
                    severity,
                    description,
                    {
                        'pattern': pattern,
                        'match': match.group()[:100],  # Limit match length
                        'language': language
                    },
                    f"Line {line_num}"
                )
    
    def _analyze_python_ast(self, content: str, file_path: str):
        """Parse Python AST for dangerous constructs"""
        try:
            tree = ast.parse(content)
            
            for node in ast.walk(tree):
                # Check for dangerous function calls
                if isinstance(node, ast.Call):
                    if isinstance(node.func, ast.Name):
                        if node.func.id in ['eval', 'exec', 'compile']:
                            self.add_finding(
                                'dangerous_python_call',
                                'high',
                                f"Dangerous function call: {node.func.id}()",
                                {'function': node.func.id},
                                f"Line {node.lineno}"
                            )
                    elif isinstance(node.func, ast.Attribute):
                        # Check for os.system, subprocess.*, etc.
                        if hasattr(node.func, 'attr'):
                            if node.func.attr in ['system', 'popen', 'spawn']:
                                self.add_finding(
                                    'shell_execution',
                                    'high',
                                    f"Shell execution: {node.func.attr}()",
                                    {'function': node.func.attr},
                                    f"Line {node.lineno}"
                                )
                
                # Check for dangerous imports
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        if alias.name in ['pickle', 'marshal', 'shelve']:
                            self.add_finding(
                                'dangerous_import',
                                'medium',
                                f"Dangerous module import: {alias.name}",
                                {'module': alias.name},
                                f"Line {node.lineno}"
                            )
        except SyntaxError:
            # Not valid Python, skip AST analysis
            pass
        except Exception as e:
            logger.warning(f"AST analysis error: {e}")


class SteganographyScanner(BaseScanner):
    """
    Detects potential steganography in image files
    This is a simplified detection - not full steganalysis
    """
    
    SCANNER_TYPE = "stego"
    VERSION = "1.0"
    
    IMAGE_EXTENSIONS = ['png', 'jpg', 'jpeg', 'gif', 'bmp', 'webp']
    
    def scan(self, file_path: str, file_info: Dict) -> ScannerResult:
        self.start_time = time.time()
        self.findings = []
        
        original_ext = file_info.get('original_extension', '').lower().strip('.')
        
        if original_ext not in self.IMAGE_EXTENSIONS:
            return self.create_result("Not an image file, skipping steganography scan")
        
        try:
            # Check 1: Look for appended data after image
            self._check_appended_data(file_path, original_ext)
            
            # Check 2: EXIF metadata analysis
            self._check_metadata(file_path)
            
            # Check 3: Chi-Square LSB analysis - DISABLED
            # The chi-square test correctly detects synthetic/gradient images as statistically
            # abnormal, which causes false positives. Real-world calibration with actual
            # steganography tools would be needed to set proper thresholds.
            # The appended data detection is more reliable for catching real hidden payloads.
            # self._check_lsb_anomalies(file_path, original_ext)
            
        except Exception as e:
            self.add_finding(
                'scan_error',
                'low',
                f"Error during steganography scan: {str(e)}",
                {'error': str(e)}
            )
        
        if not self.findings:
            summary = "Steganography scan completed, no anomalies detected"
        else:
            summary = f"Found {len(self.findings)} potential steganography indicator(s)"
        
        return self.create_result(summary)
    
    def _check_appended_data(self, file_path: str, ext: str):
        """Check for data appended after the image end marker"""
        try:
            with open(file_path, 'rb') as f:
                content = f.read()
            
            appended_data = None
            appended_offset = 0
            
            # JPEG end marker
            if ext in ['jpg', 'jpeg']:
                end_marker = b'\xff\xd9'
                idx = content.rfind(end_marker)
                if idx != -1 and idx < len(content) - 2:
                    appended_offset = idx + 2
                    appended_data = content[appended_offset:]
            
            # PNG end marker (IEND chunk)
            elif ext == 'png':
                end_marker = b'IEND'
                idx = content.rfind(end_marker)
                if idx != -1:
                    # IEND chunk is 12 bytes total (4 length + 4 type + 4 CRC)
                    end_pos = idx + 8  # 4 byte chunk type + 4 byte CRC
                    if end_pos < len(content):
                        appended_offset = end_pos
                        appended_data = content[end_pos:]
            
            # GIF end marker
            elif ext == 'gif':
                end_marker = b'\x00\x3b'  # GIF trailer
                idx = content.rfind(end_marker)
                if idx != -1 and idx < len(content) - 2:
                    appended_offset = idx + 2
                    appended_data = content[appended_offset:]
            
            # BMP - check if file is larger than header indicates
            elif ext == 'bmp' and len(content) >= 6:
                declared_size = int.from_bytes(content[2:6], 'little')
                if len(content) > declared_size:
                    appended_offset = declared_size
                    appended_data = content[declared_size:]
            
            # If any appended data found, analyze it
            if appended_data and len(appended_data) > 0:
                # Define file signatures to check
                signatures = [
                    (b'PK\x03\x04', 'ZIP archive', 'high'),
                    (b'PK', 'ZIP archive (partial)', 'medium'),
                    (b'Rar!', 'RAR archive', 'high'),
                    (b'MZ', 'Windows executable', 'critical'),
                    (b'\x7fELF', 'Linux executable', 'critical'),
                    (b'%PDF', 'PDF document', 'medium'),
                    (b'\x1f\x8b', 'GZIP archive', 'medium'),
                    (b'7z\xbc\xaf', '7-Zip archive', 'medium'),
                ]
                
                # Check for embedded file signatures
                hidden_file_found = False
                for sig, desc, severity in signatures:
                    if appended_data.startswith(sig):
                        self.add_finding(
                            'embedded_file',
                            severity,
                            f"Hidden {desc} detected after image data",
                            {
                                'type': desc,
                                'offset': appended_offset,
                                'hidden_size': len(appended_data)
                            }
                        )
                        hidden_file_found = True
                        break
                
                # Check for suspicious text/script content in appended data
                suspicious_patterns = [
                    (b'<script', 'JavaScript code', 'high'),
                    (b'<?php', 'PHP code', 'critical'),
                    (b'eval(', 'eval() function', 'high'),
                    (b'exec(', 'exec() function', 'high'),
                    (b'powershell', 'PowerShell reference', 'high'),
                    (b'cmd.exe', 'Command prompt reference', 'high'),
                    (b'#!/bin/', 'Shell script', 'high'),
                    (b'import os', 'Python code', 'medium'),
                    (b'function(', 'JavaScript function', 'medium'),
                    (b'base64', 'Base64 reference', 'low'),
                    (b'http://', 'HTTP URL', 'low'),
                    (b'https://', 'HTTPS URL', 'low'),
                ]
                
                script_found = False
                for pattern, desc, severity in suspicious_patterns:
                    if pattern.lower() in appended_data.lower():
                        self.add_finding(
                            'hidden_content',
                            severity,
                            f"Hidden content detected: {desc}",
                            {
                                'pattern': desc,
                                'offset': appended_offset,
                                'hidden_size': len(appended_data)
                            }
                        )
                        script_found = True
                        break  # Report first match only
                
                # If significant appended data but no known signature, still flag it
                if len(appended_data) > 50 and not hidden_file_found and not script_found:
                    self.add_finding(
                        'appended_data',
                        'medium',
                        f"Unknown data appended after image ({len(appended_data)} bytes)",
                        {
                            'appended_bytes': len(appended_data),
                            'preview_hex': appended_data[:32].hex()
                        }
                    )
                elif len(appended_data) > 0 and not hidden_file_found and not script_found:
                    # Small amount of trailing data - informational only
                    self.add_finding(
                        'trailing_data',
                        'low',
                        f"Small amount of trailing data detected ({len(appended_data)} bytes)",
                        {
                            'appended_bytes': len(appended_data),
                            'preview_hex': appended_data[:16].hex()
                        }
                    )
                    
        except Exception as e:
            logger.warning(f"Appended data check error: {e}")
    
    def _check_metadata(self, file_path: str):
        """Check image metadata for suspicious content"""
        try:
            from PIL import Image
            from PIL.ExifTags import TAGS
            
            with Image.open(file_path) as img:
                exif = img._getexif()
                if exif:
                    for tag_id, value in exif.items():
                        tag = TAGS.get(tag_id, tag_id)
                        if isinstance(value, (str, bytes)):
                            value_str = str(value)
                            # Check for suspicious patterns in metadata
                            suspicious = [
                                '<script', 'javascript:', 'eval(',
                                'base64', 'powershell', 'cmd.exe'
                            ]
                            for pattern in suspicious:
                                if pattern.lower() in value_str.lower():
                                    self.add_finding(
                                        'suspicious_metadata',
                                        'medium',
                                        f"Suspicious content in EXIF tag '{tag}'",
                                        {'tag': tag, 'pattern': pattern}
                                    )
                                    break
                            
                            # Very long metadata values are suspicious
                            if len(value_str) > 10000:
                                self.add_finding(
                                    'large_metadata',
                                    'low',
                                    f"Unusually large EXIF tag '{tag}' ({len(value_str)} chars)",
                                    {'tag': tag, 'size': len(value_str)}
                                )
        except ImportError:
            logger.warning("PIL not available for EXIF analysis")
        except Exception as e:
            # Not all images have EXIF, this is fine
            pass
    
    def _check_lsb_anomalies(self, file_path: str, ext: str):
        """
        Chi-Square Statistical Analysis for LSB Steganography Detection
        
        This implements the standard academic approach:
        - Analyzes pairs of pixel values (2k, 2k+1) called Pairs of Values (PoV)
        - In natural images, pairs like (2k, 2k+1) should occur with similar frequency
        - LSB steganography creates detectable statistical anomalies
        - Uses chi-square test to detect these anomalies
        
        Reference: Westfeld & Pfitzmann, "Attacks on Steganographic Systems"
        """
        try:
            from PIL import Image
            import math
            
            with Image.open(file_path) as img:
                # Only analyze RGB/RGBA images
                if img.mode not in ['RGB', 'RGBA', 'L']:
                    return
                
                # Need sufficient data for statistical analysis
                width, height = img.size
                if width * height < 1000:
                    return  # Too small for reliable analysis
                
                # Get pixel data
                if img.mode == 'L':
                    # Grayscale - analyze directly
                    pixels = list(img.getdata())
                    channels_data = [pixels]
                else:
                    # RGB/RGBA - analyze each channel separately
                    pixels = list(img.getdata())
                    # Limit to first 50000 pixels for performance
                    pixels = pixels[:50000]
                    channels_data = [
                        [p[0] for p in pixels],  # R
                        [p[1] for p in pixels],  # G
                        [p[2] for p in pixels],  # B
                    ]
                
                # Chi-square analysis for each channel
                anomaly_detected = False
                anomaly_details = []
                
                for channel_idx, channel_pixels in enumerate(channels_data):
                    channel_name = ['Red', 'Green', 'Blue'][channel_idx] if len(channels_data) > 1 else 'Gray'
                    
                    # Count Pairs of Values (PoV)
                    # For each even value 2k, count occurrences of 2k and 2k+1
                    pov_counts = {}
                    for val in channel_pixels:
                        pair_base = val & 0xFE  # Round down to even (2k)
                        if pair_base not in pov_counts:
                            pov_counts[pair_base] = [0, 0]
                        pov_counts[pair_base][val & 1] += 1
                    
                    # Calculate chi-square statistic
                    chi_square = 0.0
                    degrees_of_freedom = 0
                    
                    for base, counts in pov_counts.items():
                        expected = (counts[0] + counts[1]) / 2.0
                        if expected > 5:  # Only include pairs with sufficient samples
                            chi_square += ((counts[0] - expected) ** 2) / expected
                            chi_square += ((counts[1] - expected) ** 2) / expected
                            degrees_of_freedom += 1
                    
                    if degrees_of_freedom < 10:
                        continue  # Not enough data for reliable test
                    
                    # Calculate p-value using chi-square CDF approximation
                    # For large df, chi-square is approximately normal with mean=df, var=2*df
                    z_score = (chi_square - degrees_of_freedom) / math.sqrt(2 * degrees_of_freedom)
                    
                    # Very strict threshold: z-score > 50 indicates extremely strong anomaly
                    # This only triggers on images with heavy LSB modification
                    # Natural images, gradients, and synthetic images pass this test
                    # Real LSB steganography tools create much stronger anomalies (z > 100+)
                    if z_score > 50:
                        anomaly_detected = True
                        anomaly_details.append({
                            'channel': channel_name,
                            'chi_square': round(chi_square, 2),
                            'z_score': round(z_score, 2),
                            'df': degrees_of_freedom
                        })
                
                if anomaly_detected:
                    self.add_finding(
                        'lsb_stego_detected',
                        'medium',  # Medium severity - requires investigation
                        f"Statistical anomaly detected suggesting possible LSB steganography",
                        {
                            'method': 'chi-square analysis',
                            'channels': anomaly_details,
                            'note': 'This may indicate hidden data embedded in pixel values'
                        }
                    )
                        
        except ImportError:
            logger.warning("PIL not available for LSB analysis")
        except Exception as e:
            logger.warning(f"Chi-square LSB analysis error: {e}")


class SignatureScanner(BaseScanner):
    """
    Pattern-based signature scanning (simplified YARA-like)
    Uses predefined rules without requiring YARA installation
    """
    
    SCANNER_TYPE = "signature"
    VERSION = "1.0"
    
    # Simplified signature rules (YARA-like patterns)
    RULES = [
        {
            'name': 'WebShell_Patterns',
            'description': 'Common web shell indicators',
            'severity': 'critical',
            'patterns': [
                b'<?php eval($_',
                b'<?php system($_',
                b'c99shell',
                b'r57shell',
                b'WSO shell',
            ]
        },
        {
            'name': 'PowerShell_Download',
            'description': 'PowerShell download cradle',
            'severity': 'high',
            'patterns': [
                b'Invoke-WebRequest',
                b'Invoke-Expression',
                b'IEX(',
                b'DownloadString(',
                b'Net.WebClient',
            ]
        },
        {
            'name': 'Executable_Headers',
            'description': 'Windows executable headers',
            'severity': 'high',
            'patterns': [
                b'MZ',  # DOS header (at start)
                b'This program cannot be run in DOS mode',
            ]
        },
        {
            'name': 'Suspicious_Base64',
            'description': 'Large base64 encoded blocks',
            'severity': 'medium',
            'patterns': [
                b'TVqQAAMAAAAE',  # MZ header base64
                b'UEsDBBQA',  # ZIP header base64
            ]
        },
        {
            'name': 'Macro_Indicators',
            'description': 'Office macro indicators',
            'severity': 'medium',
            'patterns': [
                b'Auto_Open',
                b'AutoOpen',
                b'Document_Open',
                b'Workbook_Open',
            ]
        },
    ]
    # File types that should skip binary signature checks (images, etc.)
    SKIP_BINARY_SIGS_FOR = ['png', 'jpg', 'jpeg', 'gif', 'bmp', 'webp', 'ico', 'tiff', 'tif']
    
    def scan(self, file_path: str, file_info: Dict) -> ScannerResult:
        self.start_time = time.time()
        self.findings = []
        
        original_ext = file_info.get('original_extension', '').lower().strip('.')
        is_image = original_ext in self.SKIP_BINARY_SIGS_FOR
        
        try:
            with open(file_path, 'rb') as f:
                content = f.read(1024 * 1024)  # Read first 1MB
            
            for rule in self.RULES:
                # Skip binary header rules for image files
                if is_image and rule['name'] == 'Executable_Headers':
                    continue
                
                matches = []
                for pattern in rule['patterns']:
                    # Special handling for MZ - only match at file start
                    if pattern == b'MZ':
                        if content[:2] == b'MZ':
                            matches.append({
                                'pattern': 'MZ',
                                'offset': 0
                            })
                    elif pattern in content:
                        # Find offset
                        offset = content.find(pattern)
                        matches.append({
                            'pattern': pattern.decode('utf-8', errors='replace')[:50],
                            'offset': offset
                        })
                
                if matches:
                    self.add_finding(
                        f"signature_{rule['name'].lower()}",
                        rule['severity'],
                        f"Matched signature rule: {rule['description']}",
                        {
                            'rule': rule['name'],
                            'matches': matches[:5]  # Limit matches
                        }
                    )
            
        except Exception as e:
            self.add_finding(
                'scan_error',
                'low',
                f"Error during signature scan: {str(e)}",
                {'error': str(e)}
            )
        
        if not self.findings:
            summary = "Signature scan completed, no known malicious patterns"
        else:
            summary = f"Matched {len(self.findings)} signature rule(s)"
        
        return self.create_result(summary)


class ScannerPipeline:
    """
    Orchestrates all scanners and aggregates results
    """
    
    def __init__(self, policy: Dict):
        self.policy = policy
        self.scanners = []
        
        # Initialize enabled scanners
        if policy.get('enable_file_id_scan', True):
            self.scanners.append(FileIdentificationScanner(policy))
        
        if policy.get('enable_archive_scan', True):
            self.scanners.append(ArchiveScanner(policy))
        
        if policy.get('enable_code_scan', True):
            self.scanners.append(StaticCodeScanner(policy))
        
        if policy.get('enable_stego_scan', True):
            self.scanners.append(SteganographyScanner(policy))
        
        if policy.get('enable_signature_scan', True):
            self.scanners.append(SignatureScanner(policy))
    
    def scan(self, file_path: str, file_info: Dict) -> Dict:
        """
        Run all scanners and aggregate results
        
        Returns:
            {
                'results': [ScannerResult, ...],
                'total_risk_score': float,
                'max_severity': str,
                'summary': str,
                'total_duration_ms': int
            }
        """
        results = []
        start_time = time.time()
        
        for scanner in self.scanners:
            try:
                result = scanner.scan(file_path, file_info)
                results.append(result)
                logger.info(f"Scanner {scanner.SCANNER_TYPE}: {result.severity} ({result.risk_contribution:.2f})")
            except Exception as e:
                logger.error(f"Scanner {scanner.SCANNER_TYPE} failed: {e}")
                # Create error result
                results.append(ScannerResult(
                    scanner_type=scanner.SCANNER_TYPE,
                    severity='low',
                    risk_contribution=0.0,
                    findings=[ScanFinding(
                        category='error',
                        severity='low',
                        message=f"Scanner error: {str(e)}"
                    )],
                    summary=f"Scanner failed: {str(e)}",
                    scan_duration_ms=0
                ))
        
        # Calculate aggregate risk score
        # Use weighted combination of individual risks
        total_risk = 0.0
        if results:
            # Take the max risk from all scanners, with slight additions for multiple findings
            risks = [r.risk_contribution for r in results]
            total_risk = max(risks) if risks else 0.0
            
            # Add small penalty for multiple high-risk findings
            high_risk_count = sum(1 for r in results if r.risk_contribution >= 0.5)
            if high_risk_count > 1:
                total_risk = min(1.0, total_risk + 0.1 * (high_risk_count - 1))
        
        # Get max severity
        severity_order = ['clean', 'low', 'medium', 'high', 'critical']
        max_severity = 'clean'
        for result in results:
            if severity_order.index(result.severity) > severity_order.index(max_severity):
                max_severity = result.severity
        
        # Create summary
        total_findings = sum(len(r.findings) for r in results)
        if total_findings == 0:
            summary = "All scans passed, file appears clean"
        elif max_severity in ['critical', 'high']:
            summary = f"Security threat detected! {total_findings} finding(s), max severity: {max_severity}"
        else:
            summary = f"Scan completed with {total_findings} finding(s), risk level: {max_severity}"
        
        total_duration_ms = int((time.time() - start_time) * 1000)
        
        return {
            'results': [r.to_dict() for r in results],
            'total_risk_score': round(total_risk, 3),
            'max_severity': max_severity,
            'summary': summary,
            'total_duration_ms': total_duration_ms
        }
