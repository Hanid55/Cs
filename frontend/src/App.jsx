import { useState, useEffect } from 'react';
import './index.css';
import api from './api';

// Icons as simple components
const Icons = {
  Shield: () => <span>🛡️</span>,
  Upload: () => <span>📤</span>,
  Dashboard: () => <span>📊</span>,
  Settings: () => <span>⚙️</span>,
  Files: () => <span>📁</span>,
  Alert: () => <span>⚠️</span>,
  Check: () => <span>✓</span>,
  X: () => <span>✕</span>,
  Clock: () => <span>🕐</span>,
  Search: () => <span>🔍</span>,
  Filter: () => <span>🔽</span>,
  Refresh: () => <span>🔄</span>,
  Download: () => <span>⬇️</span>,
  Trash: () => <span>🗑️</span>,
  Eye: () => <span>👁️</span>,
  Lock: () => <span>🔒</span>,
  Unlock: () => <span>🔓</span>,
  Warning: () => <span>⚠️</span>,
  Info: () => <span>ℹ️</span>,
  Scan: () => <span>🔬</span>,
  Clean: () => <span>🧹</span>,
};

// Sidebar Navigation
function Sidebar({ currentPage, setCurrentPage }) {
  const navItems = [
    { id: 'dashboard', label: 'Dashboard', icon: <Icons.Dashboard /> },
    { id: 'upload', label: 'Upload File', icon: <Icons.Upload /> },
    { id: 'files', label: 'All Files', icon: <Icons.Files /> },
    { id: 'review', label: 'Manual Review', icon: <Icons.Eye /> },
    { id: 'policy', label: 'Policy Settings', icon: <Icons.Settings /> },
  ];

  return (
    <aside className="sidebar">
      <div className="logo">
        <div className="logo-icon">
          <Icons.Shield />
        </div>
        <div className="logo-text">Firewall Gateway</div>
      </div>

      <nav className="nav-section">
        <div className="nav-title">Main Menu</div>
        {navItems.map(item => (
          <button
            key={item.id}
            className={`nav-link ${currentPage === item.id ? 'active' : ''}`}
            onClick={() => setCurrentPage(item.id)}
          >
            <span className="icon">{item.icon}</span>
            <span>{item.label}</span>
          </button>
        ))}
      </nav>

      <div style={{ marginTop: 'auto', padding: 'var(--spacing-md)' }}>
        <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>
          Firewall Gateway v1.0
        </div>
      </div>
    </aside>
  );
}

// Dashboard Page
function Dashboard() {
  const [stats, setStats] = useState(null);
  const [threats, setThreats] = useState([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    loadData();
  }, []);

  const loadData = async () => {
    try {
      setLoading(true);
      const [statsData, threatsData] = await Promise.all([
        api.getDashboardStats(7),
        api.getRecentThreats(5),
      ]);
      setStats(statsData);
      setThreats(threatsData.threats || []);
    } catch (error) {
      console.error('Failed to load dashboard:', error);
    } finally {
      setLoading(false);
    }
  };

  if (loading) {
    return <DashboardSkeleton />;
  }

  return (
    <div className="fade-in">
      <div className="page-header">
        <h1 className="page-title">Security Dashboard</h1>
        <p className="page-subtitle">Monitor file uploads and security threats in real-time</p>
      </div>

      {/* Stats Grid */}
      <div className="stats-grid">
        <StatCard
          icon={<Icons.Upload />}
          value={stats?.total_uploads || 0}
          label="Total Uploads"
          variant="default"
        />
        <StatCard
          icon={<Icons.Check />}
          value={stats?.status_distribution?.allowed || 0}
          label="Files Allowed"
          variant="success"
        />
        <StatCard
          icon={<Icons.Alert />}
          value={stats?.threats_detected || 0}
          label="Threats Detected"
          variant="danger"
        />
        <StatCard
          icon={<Icons.Clock />}
          value={stats?.pending_review || 0}
          label="Pending Review"
          variant="warning"
        />
      </div>

      <div className="grid-2">
        {/* Risk Distribution */}
        <div className="card">
          <div className="card-header">
            <h3 className="card-title">Risk Distribution</h3>
          </div>
          <RiskDistribution data={stats?.risk_distribution} />
        </div>

        {/* Recent Threats */}
        <div className="card">
          <div className="card-header">
            <h3 className="card-title">Recent Threats</h3>
          </div>
          {threats.length > 0 ? (
            <div className="findings-list">
              {threats.map(threat => (
                <div key={threat.id} className="finding-item">
                  <div className={`finding-severity ${threat.risk_score >= 0.8 ? 'critical' : 'high'}`} />
                  <div className="finding-content">
                    <div className="finding-title">{threat.filename}</div>
                    <div className="finding-details">
                      Risk: {(threat.risk_score * 100).toFixed(0)}% • {threat.status}
                    </div>
                  </div>
                </div>
              ))}
            </div>
          ) : (
            <div className="empty-state">
              <div className="empty-icon"><Icons.Shield /></div>
              <p>No threats detected recently</p>
            </div>
          )}
        </div>
      </div>

      {/* Status Distribution */}
      <div className="card" style={{ marginTop: 'var(--spacing-lg)' }}>
        <div className="card-header">
          <h3 className="card-title">Status Overview</h3>
          <button className="btn btn-secondary btn-sm" onClick={loadData}>
            <Icons.Refresh /> Refresh
          </button>
        </div>
        <StatusBars data={stats?.status_distribution} total={stats?.total_uploads} />
      </div>
    </div>
  );
}

function DashboardSkeleton() {
  return (
    <div>
      <div className="page-header">
        <div className="skeleton" style={{ width: '250px', height: '32px', marginBottom: '8px' }} />
        <div className="skeleton" style={{ width: '350px', height: '20px' }} />
      </div>
      <div className="stats-grid">
        {[1, 2, 3, 4].map(i => (
          <div key={i} className="skeleton" style={{ height: '120px' }} />
        ))}
      </div>
    </div>
  );
}

function StatCard({ icon, value, label, variant = 'default' }) {
  return (
    <div className={`stat-card ${variant}`}>
      <div className="stat-icon">{icon}</div>
      <div className="stat-value">{value}</div>
      <div className="stat-label">{label}</div>
    </div>
  );
}

function RiskDistribution({ data }) {
  if (!data) return null;

  const total = Object.values(data).reduce((a, b) => a + b, 0) || 1;
  const items = [
    { key: 'clean', label: 'Clean', color: 'var(--accent-green)' },
    { key: 'low', label: 'Low', color: 'var(--accent-blue)' },
    { key: 'medium', label: 'Medium', color: 'var(--accent-yellow)' },
    { key: 'high', label: 'High', color: 'var(--accent-orange)' },
    { key: 'critical', label: 'Critical', color: 'var(--accent-red)' },
  ];

  return (
    <div>
      {items.map(item => (
        <div key={item.key} style={{ marginBottom: 'var(--spacing-md)' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '4px' }}>
            <span style={{ fontSize: '0.875rem', color: 'var(--text-secondary)' }}>{item.label}</span>
            <span style={{ fontSize: '0.875rem', fontWeight: '500' }}>{data[item.key] || 0}</span>
          </div>
          <div className="progress-bar">
            <div
              className="progress-fill"
              style={{
                width: `${((data[item.key] || 0) / total) * 100}%`,
                background: item.color,
              }}
            />
          </div>
        </div>
      ))}
    </div>
  );
}

function StatusBars({ data, total }) {
  if (!data || !total) return null;

  const statuses = [
    { key: 'allowed', label: 'Allowed', color: 'success' },
    { key: 'sanitized', label: 'Sanitized', color: 'primary' },
    { key: 'quarantined', label: 'Quarantined', color: 'warning' },
    { key: 'blocked', label: 'Blocked', color: 'danger' },
    { key: 'pending_review', label: 'Pending', color: 'warning' },
  ];

  return (
    <div style={{ display: 'flex', gap: 'var(--spacing-md)' }}>
      {statuses.map(status => {
        const count = data[status.key] || 0;
        const pct = total > 0 ? ((count / total) * 100).toFixed(1) : 0;
        return (
          <div key={status.key} style={{ flex: 1, textAlign: 'center' }}>
            <div style={{ fontSize: '1.5rem', fontWeight: '700' }}>{count}</div>
            <div style={{ fontSize: '0.75rem', color: 'var(--text-secondary)' }}>{status.label}</div>
            <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>{pct}%</div>
          </div>
        );
      })}
    </div>
  );
}

// Upload Page
function UploadPage() {
  const [dragOver, setDragOver] = useState(false);
  const [uploading, setUploading] = useState(false);
  const [result, setResult] = useState(null);
  const [policy, setPolicy] = useState(null);

  useEffect(() => {
    loadPolicy();
  }, []);

  const loadPolicy = async () => {
    try {
      const data = await api.getActivePolicy();
      setPolicy(data);
    } catch (error) {
      console.error('Failed to load policy:', error);
    }
  };

  const handleDrop = async (e) => {
    e.preventDefault();
    setDragOver(false);

    const files = e.dataTransfer?.files || e.target?.files;
    if (files && files.length > 0) {
      await uploadFile(files[0]);
    }
  };

  const uploadFile = async (file) => {
    setUploading(true);
    setResult(null);

    try {
      const data = await api.uploadFile(file);
      setResult(data);
    } catch (error) {
      setResult({ error: error.message, status: 'error' });
    } finally {
      setUploading(false);
    }
  };

  return (
    <div className="fade-in">
      <div className="page-header">
        <h1 className="page-title">Upload File</h1>
        <p className="page-subtitle">Upload files for security scanning and analysis</p>
      </div>

      {/* Policy Info */}
      {policy && (
        <div className="card" style={{ marginBottom: 'var(--spacing-lg)' }}>
          <div className="card-header">
            <h3 className="card-title"><Icons.Info /> Active Policy</h3>
            <span className={`badge ${policy.decision_mode === 'auto' ? 'badge-success' : 'badge-warning'}`}>
              {policy.decision_mode === 'auto' ? 'Automatic' : 'Manual Review'}
            </span>
          </div>
          <div style={{ display: 'flex', gap: 'var(--spacing-xl)', fontSize: '0.875rem' }}>
            <div>
              <span style={{ color: 'var(--text-muted)' }}>Max Size: </span>
              <span>{policy.max_file_size_mb} MB</span>
            </div>
            <div>
              <span style={{ color: 'var(--text-muted)' }}>Allowed: </span>
              <span>{policy.allowed_extensions?.slice(0, 5).join(', ')}...</span>
            </div>
            <div>
              <span style={{ color: 'var(--text-muted)' }}>Sanitization: </span>
              <span>{policy.enable_sanitization ? 'Enabled' : 'Disabled'}</span>
            </div>
          </div>
        </div>
      )}

      {/* Upload Zone */}
      <div
        className={`upload-zone ${dragOver ? 'dragover' : ''}`}
        onDragOver={(e) => { e.preventDefault(); setDragOver(true); }}
        onDragLeave={() => setDragOver(false)}
        onDrop={handleDrop}
        onClick={() => document.getElementById('file-input').click()}
        style={{ padding: '4rem', marginBottom: 'var(--spacing-lg)' }}
      >
        <input
          type="file"
          id="file-input"
          style={{ display: 'none' }}
          onChange={handleDrop}
        />
        {uploading ? (
          <div className="scan-progress">
            <div className="spinner" style={{ fontSize: '3rem', marginBottom: 'var(--spacing-lg)' }}>
              <Icons.Scan />
            </div>
            <div className="scan-status">Scanning file...</div>
            <div className="scan-details">Running security analysis</div>
          </div>
        ) : (
          <>
            <div className="upload-icon"><Icons.Upload /></div>
            <div className="upload-text">Drop file here or click to upload</div>
            <div className="upload-hint">Supported: Images, PDFs, Documents, Archives</div>
          </>
        )}
      </div>

      {/* Result Display */}
      {result && <ScanResult result={result} />}
    </div>
  );
}

function ScanResult({ result }) {
  const [showDetails, setShowDetails] = useState(false);
  const [fileDetails, setFileDetails] = useState(null);

  // Load detailed findings when expanding
  const loadDetails = async () => {
    if (result.file_id && !fileDetails) {
      try {
        const data = await api.getFile(result.file_id);
        setFileDetails(data);
      } catch (error) {
        console.error('Failed to load details:', error);
      }
    }
    setShowDetails(!showDetails);
  };

  const getStatusInfo = () => {
    switch (result.status) {
      case 'allow':
        return { icon: <Icons.Check />, color: 'success', text: 'Allowed' };
      case 'sanitize':
      case 'sanitized':
        return { icon: <Icons.Clean />, color: 'primary', text: 'Sanitized' };
      case 'block':
      case 'blocked':
        return { icon: <Icons.X />, color: 'danger', text: 'Blocked' };
      case 'quarantine':
      case 'quarantined':
        return { icon: <Icons.Lock />, color: 'warning', text: 'Quarantined' };
      case 'manual_review':
        return { icon: <Icons.Eye />, color: 'warning', text: 'Pending Review' };
      case 'error':
        return { icon: <Icons.Alert />, color: 'danger', text: 'Error' };
      default:
        return { icon: <Icons.Info />, color: 'info', text: result.status };
    }
  };

  const getSeverityColor = (severity) => {
    switch (severity) {
      case 'critical': return 'var(--accent-red)';
      case 'high': return 'var(--accent-orange)';
      case 'medium': return 'var(--accent-yellow)';
      case 'low': return 'var(--accent-blue)';
      default: return 'var(--accent-green)';
    }
  };

  const status = getStatusInfo();

  return (
    <div className="card fade-in">
      <div className="card-header">
        <h3 className="card-title">Scan Result</h3>
        <span className={`badge badge-${status.color}`}>
          {status.icon} {status.text}
        </span>
      </div>

      {result.error ? (
        <div style={{ color: 'var(--accent-red)' }}>{result.error}</div>
      ) : (
        <>
          <div style={{ marginBottom: 'var(--spacing-lg)' }}>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: 'var(--spacing-md)' }}>
              <div>
                <div style={{ color: 'var(--text-muted)', fontSize: '0.75rem' }}>Filename</div>
                <div style={{ fontWeight: '500' }}>{result.filename}</div>
              </div>
              <div>
                <div style={{ color: 'var(--text-muted)', fontSize: '0.75rem' }}>Risk Score</div>
                <div style={{ fontWeight: '500', color: getSeverityColor(result.max_severity) }}>
                  {(result.risk_score * 100).toFixed(0)}%
                </div>
              </div>
              <div>
                <div style={{ color: 'var(--text-muted)', fontSize: '0.75rem' }}>Findings</div>
                <div style={{ fontWeight: '500' }}>{result.findings_count || 0} issue(s)</div>
              </div>
              <div>
                <div style={{ color: 'var(--text-muted)', fontSize: '0.75rem' }}>Scan Time</div>
                <div style={{ fontWeight: '500' }}>{result.scan_duration_ms}ms</div>
              </div>
            </div>
          </div>

          <div className="risk-meter" style={{ marginBottom: 'var(--spacing-lg)' }}>
            <span style={{ color: 'var(--text-secondary)', fontSize: '0.875rem' }}>Risk Level</span>
            <div className="risk-bar">
              <div
                className={`progress-fill ${result.risk_score >= 0.8 ? 'danger' : result.risk_score >= 0.4 ? 'warning' : 'success'}`}
                style={{ width: `${result.risk_score * 100}%` }}
              />
            </div>
            <span className="risk-value" style={{ color: getSeverityColor(result.max_severity) }}>
              {result.max_severity?.toUpperCase() || 'CLEAN'}
            </span>
          </div>

          {/* Summary */}
          <div style={{ marginBottom: 'var(--spacing-lg)' }}>
            <div style={{ color: 'var(--text-muted)', fontSize: '0.875rem', marginBottom: 'var(--spacing-sm)' }}>
              Summary
            </div>
            <div style={{ background: 'var(--bg-tertiary)', padding: 'var(--spacing-md)', borderRadius: 'var(--radius-md)' }}>
              {result.scan_summary || result.reason}
            </div>
          </div>

          {/* View Details Button */}
          <button
            className="btn btn-secondary"
            onClick={loadDetails}
            style={{ marginBottom: 'var(--spacing-lg)' }}
          >
            <Icons.Eye /> {showDetails ? 'Hide' : 'Show'} Detailed Findings
          </button>

          {/* Detailed Findings */}
          {showDetails && fileDetails && fileDetails.scan_results && (
            <div style={{ marginBottom: 'var(--spacing-lg)' }}>
              <h4 style={{ marginBottom: 'var(--spacing-md)', color: 'var(--text-primary)' }}>
                Detailed Scanner Findings
              </h4>
              {fileDetails.scan_results.map((scanResult, idx) => (
                <div key={idx} style={{ marginBottom: 'var(--spacing-lg)', background: 'var(--bg-tertiary)', padding: 'var(--spacing-md)', borderRadius: 'var(--radius-md)' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 'var(--spacing-sm)' }}>
                    <h5 style={{ textTransform: 'capitalize', margin: 0 }}>
                      {scanResult.scanner_type.replace('_', ' ')} Scanner
                    </h5>
                    <span className={`badge badge-${scanResult.severity === 'clean' ? 'success' : scanResult.severity === 'low' ? 'info' : scanResult.severity === 'medium' ? 'warning' : 'danger'}`}>
                      {scanResult.severity.toUpperCase()}
                    </span>
                  </div>
                  <p style={{ color: 'var(--text-secondary)', fontSize: '0.875rem', margin: '0 0 var(--spacing-sm) 0' }}>
                    {scanResult.summary}
                  </p>

                  {/* Individual Findings */}
                  {scanResult.findings && scanResult.findings.length > 0 && (
                    <div style={{ marginTop: 'var(--spacing-md)' }}>
                      <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)', marginBottom: 'var(--spacing-xs)' }}>
                        Specific Issues Found:
                      </div>
                      {scanResult.findings.map((finding, fIdx) => (
                        <div
                          key={fIdx}
                          style={{
                            display: 'flex',
                            alignItems: 'flex-start',
                            gap: 'var(--spacing-sm)',
                            padding: 'var(--spacing-sm)',
                            background: 'var(--bg-secondary)',
                            borderRadius: 'var(--radius-sm)',
                            marginBottom: 'var(--spacing-xs)',
                            borderLeft: `3px solid ${getSeverityColor(finding.severity)}`
                          }}
                        >
                          <div style={{ flex: 1 }}>
                            <div style={{ fontWeight: '500', fontSize: '0.875rem' }}>
                              {finding.message}
                            </div>
                            {finding.location && (
                              <div style={{ fontSize: '0.75rem', color: 'var(--accent-cyan)' }}>
                                📍 {finding.location}
                              </div>
                            )}
                            {finding.details && Object.keys(finding.details).length > 0 && (
                              <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)', marginTop: '4px' }}>
                                {Object.entries(finding.details).map(([key, value]) => (
                                  <span key={key} style={{ marginRight: '10px' }}>
                                    <strong>{key}:</strong> {typeof value === 'object' ? JSON.stringify(value) : String(value)}
                                  </span>
                                ))}
                              </div>
                            )}
                          </div>
                          <span className={`badge badge-${finding.severity === 'critical' ? 'danger' : finding.severity === 'high' ? 'warning' : finding.severity === 'medium' ? 'info' : 'success'}`}>
                            {finding.severity}
                          </span>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}

          {(result.status === 'sanitized' || result.status === 'sanitize') && (
            <div style={{ padding: 'var(--spacing-md)', background: 'rgba(16, 185, 129, 0.1)', borderRadius: 'var(--radius-md)', color: 'var(--accent-green)' }}>
              <Icons.Clean /> File was sanitized. Metadata removed and content verified safe.
            </div>
          )}
        </>
      )}
    </div>
  );
}

// Files List Page
function FilesPage() {
  const [files, setFiles] = useState([]);
  const [loading, setLoading] = useState(true);
  const [filter, setFilter] = useState('');

  useEffect(() => {
    loadFiles();
  }, [filter]);

  const loadFiles = async () => {
    try {
      setLoading(true);
      const params = { limit: 50 };
      if (filter) params.status = filter;
      const data = await api.getFiles(params);
      setFiles(data.files || []);
    } catch (error) {
      console.error('Failed to load files:', error);
    } finally {
      setLoading(false);
    }
  };

  const downloadFile = async (fileId, filename) => {
    try {
      // Use API base URL for consistency
      const apiBase = import.meta.env.VITE_API_URL || 'http://localhost:8000/api';
      const response = await fetch(`${apiBase}/files/${fileId}/download/`, {
        method: 'GET',
        credentials: 'same-origin',
      });

      if (!response.ok) {
        const errorData = await response.json().catch(() => ({}));
        throw new Error(errorData.error || 'Download failed');
      }

      // Try to get filename from Content-Disposition header
      const contentDisposition = response.headers.get('Content-Disposition');
      let downloadFilename = filename;

      if (contentDisposition) {
        // Try to extract filename from header
        // Match: filename*=UTF-8''encoded_name or filename="name"
        const utf8Match = contentDisposition.match(/filename\*=UTF-8''(.+?)(?:;|$)/i);
        const normalMatch = contentDisposition.match(/filename="(.+?)"/);

        if (utf8Match) {
          downloadFilename = decodeURIComponent(utf8Match[1]);
        } else if (normalMatch) {
          downloadFilename = normalMatch[1];
        }
      }

      // Get blob and trigger download
      const blob = await response.blob();
      const url = window.URL.createObjectURL(blob);

      // Create and trigger download link
      const link = document.createElement('a');
      link.href = url;
      link.download = downloadFilename;
      link.style.display = 'none';
      document.body.appendChild(link);
      link.click();

      // Cleanup
      setTimeout(() => {
        document.body.removeChild(link);
        window.URL.revokeObjectURL(url);
      }, 100);

    } catch (error) {
      console.error('Download error:', error);
      alert('Download failed: ' + error.message);
    }
  };

  return (
    <div className="fade-in">
      <div className="page-header">
        <h1 className="page-title">All Files</h1>
        <p className="page-subtitle">View all uploaded files and their scan results</p>
      </div>

      <div className="card">
        <div className="card-header">
          <div style={{ display: 'flex', gap: 'var(--spacing-md)' }}>
            <select
              className="form-input form-select"
              style={{ width: '200px' }}
              value={filter}
              onChange={(e) => setFilter(e.target.value)}
            >
              <option value="">All Status</option>
              <option value="allowed">Allowed</option>
              <option value="sanitized">Sanitized</option>
              <option value="blocked">Blocked</option>
              <option value="quarantined">Quarantined</option>
              <option value="pending_review">Pending Review</option>
            </select>
          </div>
          <button className="btn btn-secondary btn-sm" onClick={loadFiles}>
            <Icons.Refresh /> Refresh
          </button>
        </div>

        {loading ? (
          <div className="skeleton" style={{ height: '200px' }} />
        ) : files.length > 0 ? (
          <div className="table-container">
            <table className="table">
              <thead>
                <tr>
                  <th>Filename</th>
                  <th>Type</th>
                  <th>Size</th>
                  <th>Risk</th>
                  <th>Status</th>
                  <th>Date</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {files.map(file => (
                  <tr key={file.id}>
                    <td style={{ fontWeight: '500' }}>{file.filename}</td>
                    <td>.{file.extension}</td>
                    <td>{formatSize(file.size)}</td>
                    <td>
                      <span className={`badge ${getRiskBadge(file.risk_score)}`}>
                        {(file.risk_score * 100).toFixed(0)}%
                      </span>
                    </td>
                    <td>
                      <span className={`badge ${getStatusBadge(file.status)}`}>
                        {file.status}
                      </span>
                    </td>
                    <td style={{ color: 'var(--text-muted)' }}>
                      {new Date(file.uploaded_at).toLocaleDateString()}
                    </td>
                    <td>
                      {(file.status === 'allowed' || file.status === 'sanitized') ? (
                        <button
                          className="btn btn-sm btn-primary"
                          onClick={() => downloadFile(file.id, file.filename)}
                        >
                          <Icons.Download /> Download
                        </button>
                      ) : (
                        <span style={{ color: 'var(--text-muted)', fontSize: '0.75rem' }}>
                          {file.status === 'blocked' ? '🚫 Blocked' :
                            file.status === 'pending_review' ? '⏳ Pending' : '—'}
                        </span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="empty-state">
            <div className="empty-icon"><Icons.Files /></div>
            <p>No files found</p>
          </div>
        )}
      </div>
    </div>
  );
}

// Manual Review Page
function ReviewPage() {
  const [files, setFiles] = useState([]);
  const [loading, setLoading] = useState(true);
  const [selectedFile, setSelectedFile] = useState(null);
  const [fileDetails, setFileDetails] = useState(null);
  const [deciding, setDeciding] = useState(false);
  const [decisionError, setDecisionError] = useState(null);
  const [decisionSuccess, setDecisionSuccess] = useState(null);

  useEffect(() => {
    loadPendingFiles();
  }, []);

  const loadPendingFiles = async () => {
    try {
      setLoading(true);
      const data = await api.getPendingFiles();
      setFiles(data.files || []);
    } catch (error) {
      console.error('Failed to load pending files:', error);
    } finally {
      setLoading(false);
    }
  };

  const loadFileDetails = async (fileId) => {
    try {
      setDecisionError(null);
      setDecisionSuccess(null);
      const data = await api.getFile(fileId);
      setFileDetails(data);
      setSelectedFile(fileId);
    } catch (error) {
      console.error('Failed to load file details:', error);
    }
  };

  const handleDecision = async (decision) => {
    if (!selectedFile) return;

    try {
      setDeciding(true);
      setDecisionError(null);
      const result = await api.makeDecision(selectedFile, decision);
      setDecisionSuccess(`File successfully ${decision === 'allow' ? 'allowed' : decision === 'block' ? 'blocked' : 'sanitized'}!`);

      // Clear selection and reload
      setTimeout(() => {
        setSelectedFile(null);
        setFileDetails(null);
        setDecisionSuccess(null);
        loadPendingFiles();
      }, 1500);
    } catch (error) {
      console.error('Decision failed:', error);
      setDecisionError(`Failed to ${decision}: ${error.message}`);
    } finally {
      setDeciding(false);
    }
  };

  const getSeverityColor = (severity) => {
    switch (severity) {
      case 'critical': return 'var(--accent-red)';
      case 'high': return 'var(--accent-orange)';
      case 'medium': return 'var(--accent-yellow)';
      case 'low': return 'var(--accent-blue)';
      default: return 'var(--accent-green)';
    }
  };

  return (
    <div className="fade-in">
      <div className="page-header">
        <h1 className="page-title">Manual Review Queue</h1>
        <p className="page-subtitle">Review and make decisions on flagged files</p>
      </div>

      <div className="grid-2">
        {/* Files List */}
        <div className="card">
          <div className="card-header">
            <h3 className="card-title">Pending Files ({files.length})</h3>
            <button className="btn btn-secondary btn-sm" onClick={loadPendingFiles}>
              <Icons.Refresh />
            </button>
          </div>

          {loading ? (
            <div className="skeleton" style={{ height: '200px' }} />
          ) : files.length > 0 ? (
            <div className="findings-list">
              {files.map(file => (
                <div
                  key={file.id}
                  className="finding-item"
                  style={{ cursor: 'pointer', background: selectedFile === file.id ? 'rgba(59, 130, 246, 0.1)' : '' }}
                  onClick={() => loadFileDetails(file.id)}
                >
                  <div className={`finding-severity ${file.risk_score >= 0.8 ? 'critical' : file.risk_score >= 0.6 ? 'high' : 'medium'}`} />
                  <div className="finding-content">
                    <div className="finding-title">{file.filename}</div>
                    <div className="finding-details">
                      Risk: {(file.risk_score * 100).toFixed(0)}% • {new Date(file.uploaded_at).toLocaleString()}
                    </div>
                  </div>
                </div>
              ))}
            </div>
          ) : (
            <div className="empty-state">
              <div className="empty-icon"><Icons.Check /></div>
              <p>No files pending review</p>
            </div>
          )}
        </div>

        {/* File Details */}
        <div className="card" style={{ maxHeight: '80vh', overflowY: 'auto' }}>
          <div className="card-header">
            <h3 className="card-title">File Details & Findings</h3>
          </div>

          {fileDetails ? (
            <>
              <div style={{ marginBottom: 'var(--spacing-lg)' }}>
                <h4 style={{ marginBottom: 'var(--spacing-md)' }}>{fileDetails.filename}</h4>
                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2, 1fr)', gap: 'var(--spacing-md)', fontSize: '0.875rem' }}>
                  <div>
                    <span style={{ color: 'var(--text-muted)' }}>Size: </span>
                    {formatSize(fileDetails.size)}
                  </div>
                  <div>
                    <span style={{ color: 'var(--text-muted)' }}>Type: </span>
                    {fileDetails.mime_type}
                  </div>
                  <div>
                    <span style={{ color: 'var(--text-muted)' }}>Hash: </span>
                    <code style={{ fontSize: '0.75rem' }}>{fileDetails.hash?.slice(0, 16)}...</code>
                  </div>
                  <div>
                    <span style={{ color: 'var(--text-muted)' }}>Risk: </span>
                    <span className={`badge ${getRiskBadge(fileDetails.risk_score)}`}>
                      {(fileDetails.risk_score * 100).toFixed(0)}%
                    </span>
                  </div>
                </div>
              </div>

              {/* Detailed Scan Results */}
              {fileDetails.scan_results && fileDetails.scan_results.length > 0 && (
                <div style={{ marginBottom: 'var(--spacing-lg)' }}>
                  <h5 style={{ marginBottom: 'var(--spacing-md)' }}>🔍 Detailed Scan Findings</h5>
                  {fileDetails.scan_results.map((scanResult, idx) => (
                    <div key={idx} style={{ marginBottom: 'var(--spacing-md)', background: 'var(--bg-tertiary)', padding: 'var(--spacing-md)', borderRadius: 'var(--radius-md)' }}>
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 'var(--spacing-sm)' }}>
                        <strong style={{ textTransform: 'capitalize' }}>
                          {scanResult.scanner_type.replace('_', ' ')} Scanner
                        </strong>
                        <span className={`badge badge-${scanResult.severity === 'clean' ? 'success' : scanResult.severity === 'low' ? 'info' : scanResult.severity === 'medium' ? 'warning' : 'danger'}`}>
                          {scanResult.severity.toUpperCase()}
                        </span>
                      </div>
                      <p style={{ color: 'var(--text-secondary)', fontSize: '0.875rem', margin: '0 0 var(--spacing-sm) 0' }}>
                        {scanResult.summary}
                      </p>

                      {/* Individual Findings */}
                      {scanResult.findings && scanResult.findings.length > 0 && (
                        <div style={{ marginTop: 'var(--spacing-sm)' }}>
                          {scanResult.findings.map((finding, fIdx) => (
                            <div
                              key={fIdx}
                              style={{
                                padding: 'var(--spacing-sm)',
                                background: 'var(--bg-secondary)',
                                borderRadius: 'var(--radius-sm)',
                                marginBottom: 'var(--spacing-xs)',
                                borderLeft: `3px solid ${getSeverityColor(finding.severity)}`
                              }}
                            >
                              <div style={{ fontWeight: '500', fontSize: '0.875rem', marginBottom: '4px' }}>
                                ⚠️ {finding.message}
                              </div>
                              {finding.location && (
                                <div style={{ fontSize: '0.75rem', color: 'var(--accent-cyan)' }}>
                                  📍 Location: {finding.location}
                                </div>
                              )}
                              {finding.details && Object.keys(finding.details).length > 0 && (
                                <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)', marginTop: '4px' }}>
                                  {Object.entries(finding.details).slice(0, 5).map(([key, value]) => (
                                    <div key={key}>
                                      <strong>{key}:</strong> {typeof value === 'object' ? JSON.stringify(value).slice(0, 100) : String(value).slice(0, 100)}
                                    </div>
                                  ))}
                                </div>
                              )}
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              )}

              {/* Success/Error Messages */}
              {decisionSuccess && (
                <div style={{ padding: 'var(--spacing-md)', background: 'rgba(16, 185, 129, 0.1)', borderRadius: 'var(--radius-md)', color: 'var(--accent-green)', marginBottom: 'var(--spacing-md)' }}>
                  ✓ {decisionSuccess}
                </div>
              )}
              {decisionError && (
                <div style={{ padding: 'var(--spacing-md)', background: 'rgba(239, 68, 68, 0.1)', borderRadius: 'var(--radius-md)', color: 'var(--accent-red)', marginBottom: 'var(--spacing-md)' }}>
                  ✕ {decisionError}
                </div>
              )}

              {/* Decision Buttons */}
              <div style={{ display: 'flex', gap: 'var(--spacing-md)' }}>
                <button
                  className="btn btn-success"
                  onClick={() => handleDecision('allow')}
                  disabled={deciding}
                >
                  <Icons.Check /> {deciding ? 'Processing...' : 'Allow'}
                </button>
                <button
                  className="btn btn-primary"
                  onClick={() => handleDecision('sanitize')}
                  disabled={deciding}
                >
                  <Icons.Clean /> {deciding ? 'Processing...' : 'Sanitize'}
                </button>
                <button
                  className="btn btn-danger"
                  onClick={() => handleDecision('block')}
                  disabled={deciding}
                >
                  <Icons.X /> {deciding ? 'Processing...' : 'Block'}
                </button>
              </div>
            </>
          ) : (
            <div className="empty-state">
              <div className="empty-icon"><Icons.Eye /></div>
              <p>Select a file to view details</p>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

// Policy Settings Page
function PolicyPage() {
  const [policy, setPolicy] = useState(null);
  const [profiles, setProfiles] = useState([]);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    loadData();
  }, []);

  const loadData = async () => {
    try {
      setLoading(true);
      const [policyData, profilesData] = await Promise.all([
        api.getActivePolicy(),
        api.getProfiles(),
      ]);
      setPolicy(policyData);
      setProfiles(profilesData.profiles || []);
    } catch (error) {
      console.error('Failed to load policy:', error);
    } finally {
      setLoading(false);
    }
  };

  const updatePolicy = (key, value) => {
    setPolicy(prev => ({ ...prev, [key]: value }));
  };

  const savePolicy = async () => {
    if (!policy.id) return;

    try {
      setSaving(true);
      await api.updatePolicy(policy.id, policy);
    } catch (error) {
      console.error('Failed to save policy:', error);
    } finally {
      setSaving(false);
    }
  };

  const applyProfile = async (profileId) => {
    try {
      await api.applyProfile(profileId);
      loadData();
    } catch (error) {
      console.error('Failed to apply profile:', error);
    }
  };

  if (loading) {
    return (
      <div>
        <div className="page-header">
          <div className="skeleton" style={{ width: '250px', height: '32px', marginBottom: '8px' }} />
          <div className="skeleton" style={{ width: '350px', height: '20px' }} />
        </div>
        <div className="skeleton" style={{ height: '400px' }} />
      </div>
    );
  }

  return (
    <div className="fade-in">
      <div className="page-header">
        <h1 className="page-title">Policy Settings</h1>
        <p className="page-subtitle">Configure security policies and scanner behavior</p>
      </div>

      {/* Quick Profiles */}
      <div className="card" style={{ marginBottom: 'var(--spacing-lg)' }}>
        <div className="card-header">
          <h3 className="card-title">Quick Profiles</h3>
        </div>
        <div style={{ display: 'flex', gap: 'var(--spacing-md)' }}>
          {profiles.map(profile => (
            <button
              key={profile.id}
              className="btn btn-secondary"
              onClick={() => applyProfile(profile.id)}
            >
              {profile.name}
            </button>
          ))}
        </div>
      </div>

      <div className="grid-2">
        {/* Scanner Settings */}
        <div className="card">
          <div className="card-header">
            <h3 className="card-title"><Icons.Scan /> Scanners</h3>
          </div>

          <div className="policy-section">
            {[
              { key: 'enable_file_id_scan', label: 'File Identification' },
              { key: 'enable_archive_scan', label: 'Archive Scanner' },
              { key: 'enable_code_scan', label: 'Static Code Analysis' },
              { key: 'enable_stego_scan', label: 'Steganography Detection' },
              { key: 'enable_signature_scan', label: 'Signature Scanner' },
              { key: 'enable_sanitization', label: 'Enable Sanitization' },
            ].map(item => (
              <div key={item.key} className="toggle-wrapper">
                <span className="toggle-label">{item.label}</span>
                <div
                  className={`toggle ${policy?.[item.key] ? 'active' : ''}`}
                  onClick={() => updatePolicy(item.key, !policy?.[item.key])}
                />
              </div>
            ))}
          </div>
        </div>

        {/* Decision Settings */}
        <div className="card">
          <div className="card-header">
            <h3 className="card-title"><Icons.Settings /> Decision Settings</h3>
          </div>

          <div className="form-group">
            <label className="form-label">Decision Mode</label>
            <select
              className="form-input form-select"
              value={policy?.decision_mode || 'auto'}
              onChange={(e) => updatePolicy('decision_mode', e.target.value)}
            >
              <option value="auto">Automatic</option>
              <option value="manual">Manual Review</option>
              <option value="hybrid">Hybrid (High-risk to manual)</option>
            </select>
          </div>

          <div className="policy-section">
            <div className="policy-section-title">Block Threshold</div>
            <div className="threshold-slider">
              <input
                type="range"
                className="slider"
                min="0"
                max="100"
                value={(policy?.auto_block_threshold || 0.8) * 100}
                onChange={(e) => updatePolicy('auto_block_threshold', e.target.value / 100)}
              />
              <span className="slider-value">{((policy?.auto_block_threshold || 0.8) * 100).toFixed(0)}%</span>
            </div>
          </div>

          <div className="policy-section">
            <div className="policy-section-title">Sanitize Threshold</div>
            <div className="threshold-slider">
              <input
                type="range"
                className="slider"
                min="0"
                max="100"
                value={(policy?.auto_sanitize_threshold || 0.4) * 100}
                onChange={(e) => updatePolicy('auto_sanitize_threshold', e.target.value / 100)}
              />
              <span className="slider-value">{((policy?.auto_sanitize_threshold || 0.4) * 100).toFixed(0)}%</span>
            </div>
          </div>
        </div>
      </div>

      {/* File Limits */}
      <div className="card" style={{ marginTop: 'var(--spacing-lg)' }}>
        <div className="card-header">
          <h3 className="card-title"><Icons.Files /> File Limits</h3>
          <button className="btn btn-primary" onClick={savePolicy} disabled={saving}>
            {saving ? 'Saving...' : 'Save Changes'}
          </button>
        </div>

        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: 'var(--spacing-lg)' }}>
          <div className="form-group">
            <label className="form-label">Max File Size (MB)</label>
            <input
              type="number"
              className="form-input"
              value={policy?.max_file_size_mb || 10}
              onChange={(e) => updatePolicy('max_file_size_mb', parseInt(e.target.value))}
            />
          </div>
          <div className="form-group">
            <label className="form-label">Max Archive Depth</label>
            <input
              type="number"
              className="form-input"
              value={policy?.max_archive_depth || 3}
              onChange={(e) => updatePolicy('max_archive_depth', parseInt(e.target.value))}
            />
          </div>
          <div className="form-group">
            <label className="form-label">Rate Limit (per min)</label>
            <input
              type="number"
              className="form-input"
              value={policy?.upload_rate_limit || 10}
              onChange={(e) => updatePolicy('upload_rate_limit', parseInt(e.target.value))}
            />
          </div>
        </div>
      </div>
    </div>
  );
}

// Utility functions
function formatSize(bytes) {
  if (bytes < 1024) return bytes + ' B';
  if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + ' KB';
  return (bytes / (1024 * 1024)).toFixed(1) + ' MB';
}

function getRiskBadge(score) {
  if (score >= 0.8) return 'badge-danger';
  if (score >= 0.6) return 'badge-warning';
  if (score >= 0.4) return 'badge-info';
  return 'badge-success';
}

function getStatusBadge(status) {
  switch (status) {
    case 'allowed': return 'badge-success';
    case 'sanitized': return 'badge-info';
    case 'blocked': return 'badge-danger';
    case 'quarantined': return 'badge-warning';
    case 'pending_review': return 'badge-purple';
    default: return 'badge-info';
  }
}

// Main App
function App() {
  const [currentPage, setCurrentPage] = useState('dashboard');

  const renderPage = () => {
    switch (currentPage) {
      case 'dashboard':
        return <Dashboard />;
      case 'upload':
        return <UploadPage />;
      case 'files':
        return <FilesPage />;
      case 'review':
        return <ReviewPage />;
      case 'policy':
        return <PolicyPage />;
      default:
        return <Dashboard />;
    }
  };

  return (
    <div className="app">
      <Sidebar currentPage={currentPage} setCurrentPage={setCurrentPage} />
      <main className="main-content">
        {renderPage()}
      </main>
    </div>
  );
}

export default App;
