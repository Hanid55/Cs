/**
 * API Service for Firewall Gateway
 */

// Use environment variable for production, fallback to localhost for development
const API_BASE = import.meta.env.VITE_API_URL || 'http://localhost:8000/api';

class ApiService {
    async request(endpoint, options = {}) {
        const url = `${API_BASE}${endpoint}`;
        const config = {
            ...options,
            headers: {
                'Accept': 'application/json',
                ...options.headers,
            },
        };

        // Don't set Content-Type for FormData
        if (!(options.body instanceof FormData)) {
            config.headers['Content-Type'] = 'application/json';
        }

        try {
            const response = await fetch(url, config);
            const data = await response.json();

            if (!response.ok) {
                throw new Error(data.error || 'Request failed');
            }

            return data;
        } catch (error) {
            console.error('API Error:', error);
            throw error;
        }
    }

    // File operations
    async uploadFile(file) {
        const formData = new FormData();
        formData.append('file', file);

        return this.request('/files/', {
            method: 'POST',
            body: formData,
        });
    }

    async getFiles(params = {}) {
        const query = new URLSearchParams(params).toString();
        return this.request(`/files/${query ? '?' + query : ''}`);
    }

    async getFile(id) {
        return this.request(`/files/${id}/`);
    }

    async getPendingFiles() {
        return this.request('/files/pending/');
    }

    async makeDecision(fileId, decision) {
        return this.request(`/files/${fileId}/decide/`, {
            method: 'POST',
            body: JSON.stringify({ decision }),
        });
    }

    // Dashboard
    async getDashboardStats(days = 7) {
        return this.request(`/dashboard/?days=${days}`);
    }

    async getRecentThreats(limit = 10) {
        return this.request(`/dashboard/threats/?limit=${limit}`);
    }

    // Policies
    async getPolicies() {
        return this.request('/policies/');
    }

    async getActivePolicy() {
        return this.request('/policies/active/');
    }

    async createPolicy(policyData) {
        return this.request('/policies/', {
            method: 'POST',
            body: JSON.stringify(policyData),
        });
    }

    async updatePolicy(id, policyData) {
        return this.request(`/policies/${id}/`, {
            method: 'PUT',
            body: JSON.stringify(policyData),
        });
    }

    async activatePolicy(id) {
        return this.request(`/policies/${id}/activate/`, {
            method: 'POST',
        });
    }

    // Profiles
    async getProfiles() {
        return this.request('/profiles/');
    }

    async applyProfile(id) {
        return this.request(`/profiles/${id}/apply/`, {
            method: 'POST',
        });
    }

    // Audit
    async getAuditLogs(params = {}) {
        const query = new URLSearchParams(params).toString();
        return this.request(`/audit/${query ? '?' + query : ''}`);
    }

    async getActivityTimeline(hours = 24) {
        return this.request(`/audit/timeline/?hours=${hours}`);
    }
}

export const api = new ApiService();
export default api;
