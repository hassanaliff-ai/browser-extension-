"""Server-owned roles and explicit route grants; unlisted routes fail closed."""
ROLE_LABELS = {
    'head_administrator': 'Head of Administrator',
    'administrator': 'Administrator',
    'manager': 'Manager',
    'normal_user': 'Normal user',
}

ROLE_LEVELS = {'normal_user': 0, 'manager': 1, 'administrator': 2, 'head_administrator': 3}
WEBSITE_ACCESS_POLICY = 'administrator-self-review-v1'

def can_approve_role(reviewer_role, requester_role, *, own=False):
    if reviewer_role not in ROLE_LEVELS or requester_role not in ROLE_LEVELS:
        return False
    if own:
        return reviewer_role == requester_role == 'head_administrator'
    return ROLE_LEVELS[reviewer_role] > ROLE_LEVELS[requester_role]


def can_review_website_request(reviewer_role, requester_role, *, own=False):
    """Website decisions allow administrators to review any active role, including self.

    Account approval continues to use the separate, stricter role hierarchy.
    """
    if reviewer_role not in ROLE_LEVELS or requester_role not in ROLE_LEVELS:
        return False
    if reviewer_role in {'head_administrator', 'administrator'}:
        return True
    return can_approve_role(reviewer_role, requester_role, own=own)

ACCESS_READS = {'/api/access/requests', '/api/access/whitelist'}
ACCESS_WRITES = {'/api/access/requests', '/api/access/check', '/api/access/consume'}
ACCESS_REVIEWS = {'/api/access/requests/{request_id}/review', '/api/access/whitelist/{entry_id}/revoke'}

READ_ROUTES = {
    '/api/database/status',
    '/api/overview', '/api/risk-policy', '/api/devices', '/api/extensions',
    '/api/findings', '/api/scans', '/api/scans/{scan_id}', '/api/overrides',
    '/api/overrides/audit', '/api/reports/monthly/stats', '/api/reports/monthly/ml',
    '/api/reports/monthly', '/api/alerts', '/api/events', '/api/governance/audit', '/api/cases', '/api/cases/{case_id}', '/api/privacy',
    '/api/privacy/retention-preview', '/api/evaluations', '/api/usability',
    '/api/threat-blocks', '/api/case-assignees', '/api/my/scans', '/api/my/scans/{scan_id}',
}
ADMIN_WRITES = {
    '/api/cases/{case_id}/remove', '/api/cases/{case_id}/block-device', '/api/cases/{case_id}/safety',
    '/api/threat-blocks/{block_id}/release',
    '/api/admin/downloads/scan', '/api/admin/downloads/scan-file',
    '/api/overrides', '/api/overrides/{override_id}/deactivate',
    '/api/reports/monthly/generate',
    '/api/alerts/{alert_id}/status',
    '/api/cases', '/api/cases/{case_id}/notes', '/api/cases/{case_id}/status',
    '/api/privacy', '/api/privacy/retention-apply', '/api/evaluations',
    '/api/usability', '/api/usability/{record_id}/status',
}
MANAGER_WRITES = {
    '/api/threat-blocks/{block_id}/release',
    '/api/threat-blocks/{block_id}/reactivate',
    '/api/cases/{case_id}/safety',
    '/api/cases', '/api/cases/{case_id}/notes', '/api/cases/{case_id}/status',
    '/api/alerts/{alert_id}/status',
}
MANAGER_READS = READ_ROUTES - {
    '/api/database/status',
    '/api/overrides', '/api/overrides/audit', '/api/privacy',
    '/api/privacy/retention-preview', '/api/evaluations', '/api/usability',
    '/api/governance/audit',
}
OWNER_ROUTES = {
    ('POST', '/api/admin/accounts/{username}/disable'),
    ('POST', '/api/admin/accounts/{username}/role'),
}

def allowed(role, method, route):
    if method == 'POST' and route == '/api/admin/accounts/{username}/validity':
        return role in {'head_administrator', 'administrator'}
    if method == 'POST' and route == '/api/threat-blocks/{block_id}/reactivate':
        return role in {'head_administrator', 'administrator', 'manager'}
    if method == 'POST' and route == '/api/live-ticket':
        return role in ROLE_LABELS
    if role in ROLE_LABELS and route == '/api/suggestions':
        return method in {'GET', 'POST'}
    if route == '/api/suggestions/{suggestion_id}/review':
        return method == 'POST' and role in {'head_administrator', 'administrator'}
    if role in ROLE_LABELS and route == '/api/feedback':
        return method in {'GET', 'POST'}
    if route == '/api/feedback/{feedback_id}/review':
        return method == 'POST' and role in {'head_administrator', 'administrator'}
    if method == 'GET' and route == '/api/ai-jobs/{job_id}':
        return role in ROLE_LABELS
    if role in ROLE_LABELS:
        if method=='POST' and route=='/api/inventory/extensions/{extension_id}/control':
            return role in {'head_administrator','administrator','manager'}
        if (method, route) in {('GET', '/api/inventory/self'), ('POST', '/api/inventory/pair'), ('POST', '/api/inventory/sync'), ('POST', '/api/inventory/connect'), ('GET','/api/inventory/extension-controls'), ('POST','/api/inventory/extensions/{extension_id}/receipt')}:
            return True
        if method == 'POST' and route in {'/api/inventory/devices', '/api/inventory/devices/{device_id}/status', '/api/inventory/devices/{device_id}/pairing-code','/api/inventory/extensions/{extension_id}/control','/api/inventory/extensions/{extension_id}/remove','/api/inventory/extensions/{extension_id}/restore','/api/inventory/devices/{device_id}/remove'}:
            return role in {'head_administrator', 'administrator'}
    if (method, route) in {('GET', '/api/admin/accounts'), ('GET', '/api/admin/registrations'),
                          ('POST', '/api/admin/registrations/{username}/approve'),
                          ('POST', '/api/admin/registrations/{username}/reject')}:
        return role in {'head_administrator', 'administrator', 'manager'}
    if role in ROLE_LABELS and route in {'/api/intelligence/scans/{scan_id}', '/api/intelligence/scans/{scan_id}/explain'}:
        return (method == 'GET' and route.endswith('{scan_id}')) or (method == 'POST' and route.endswith('/explain'))
    if route in {'/api/intelligence/reports','/api/intelligence/report-schedule'}:
        return method == 'GET' and role in {'head_administrator','administrator','manager'}
    if route == '/api/intelligence/reports/generate':
        return method == 'POST' and role in {'head_administrator','administrator'}
    if role in ROLE_LABELS:
        if (method == 'GET' and route in ACCESS_READS) or (method == 'POST' and route in ACCESS_WRITES):
            return True
        if method == 'POST' and route in ACCESS_REVIEWS:
            return role in {'head_administrator', 'administrator', 'manager'}
    if (method, route) in {('GET', '/api/admin/me'), ('POST', '/api/admin/logout'), ('POST', '/api/admin/password')}:
        return role in ROLE_LABELS
    if method == 'POST' and route in {'/api/admin/downloads/scan', '/api/admin/downloads/scan-file'}:
        return role in ROLE_LABELS
    if (method, route) in OWNER_ROUTES:
        return role == 'head_administrator'
    if role == 'normal_user':
        return (method == 'GET' and route in {'/api/risk-policy', '/api/my/scans', '/api/my/scans/{scan_id}'}) or (method == 'POST' and route in {'/api/admin/downloads/scan', '/api/admin/downloads/scan-file'})
    if role in {'head_administrator', 'administrator'}:
        return (method == 'GET' and route in READ_ROUTES) or (method == 'POST' and route in ADMIN_WRITES)
    if role == 'manager':
        return (method == 'GET' and route in MANAGER_READS) or (method == 'POST' and route in MANAGER_WRITES)
    return False

ALL_VIEWS = [
    'Threat blocklist', 'Overview', 'Alerts', 'Findings', 'Risk levels', 'Downloaded-file checks',
    'Scan history', 'Devices', 'Extensions', 'Security events', 'Whitelist & overrides',
    'Reports', 'Accounts', 'Incident cases',
    'Privacy governance', 'Detection evaluation', 'Usability and accessibility',
    'Security guidance', 'My account', 'My file history', 'Website access', 'User feedback', 'User suggestions',

]

def profile(username, role):
    views = list(ALL_VIEWS)
    if role not in ROLE_LABELS: views = []
    elif role == 'manager':
        views = [v for v in views if v not in {'Whitelist & overrides', 'Privacy governance',
            'Detection evaluation', 'Usability and accessibility'}]
    elif role == 'normal_user': views = ['Downloaded-file checks', 'My file history', 'Security guidance', 'My account', 'Website access', 'User feedback', 'User suggestions']
    return {'username': username, 'display_name': 'Head of Administrator' if role == 'head_administrator' else username,
            'role': role, 'role_label': ROLE_LABELS.get(role, 'No access'), 'views': views,
            'can_manage_accounts': role == 'head_administrator',
            'can_manage_account_validity': role in {'head_administrator', 'administrator'},
            'approvable_roles': [r for r in ('normal_user', 'manager', 'administrator') if can_approve_role(role, r)],
            'can_manage_reports': role in {'head_administrator', 'administrator'}}
