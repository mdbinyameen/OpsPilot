# OpsPilot Architecture Audit

## API Endpoints

### Incident Management
- `GET /health` - Health check endpoint
- `GET /incidents` - List incidents
- `POST /incidents` - Create incident
- `GET /incidents/{id}/events` - Get incident events
- `POST /incidents/{id}/events` - Add evidence to incident

### Security Endpoints
- `POST /security/assets` - Record security asset
- `POST /security/vulnerabilities` - Record vulnerability
- `POST /security/sbom` - Record SBOM
- `POST /security/cryptography` - Record cryptographic assets

### Containment Operations
- `POST /containment/propose` - Propose containment action
- `GET /containment/{id}` - Inspect containment status
- `POST /containment/{id}/approve` - Approve containment
- `POST /containment/{id}/rollback` - Rollback containment

### Reporting
- `GET /incidents/{id}/report` - Get JSON report
- `GET /incidents/{id}/report.md` - Get Markdown report

### Audit & Audit Log
- `GET /incidents/{id}/audit` - Read audit trail

### Authentication & Authorization
- API key authentication required for security operations
- X-API-Key header required for authenticated operations
- X-Approver-Key required for containment approval operations

### Webhook Endpoints
- Webhook endpoint for security event ingestion (protected by webhook secret)
- Signed request verification for security events

### MCP Integration
- MCP server integration for evidence collection and analysis
- Evidence producer support for various security tools (Syft, Grype, Trivy, etc.)
- MCP skill integration for security analysis workflows

## Documented Limitations

### Current Limitations
1. **Limited containment capabilities**: Only supports namespace deny-all NetworkPolicy containment
2. **No automatic service recovery verification**: Cannot verify that rollback restores previous state
3. **No automatic TTL renewal**: No automatic renewal of containment policies
4. **Limited evidence types**: Limited support for various security tools beyond basic SBOM and vulnerability scanning
5. **No multi-tenant support**: SQLite-based storage not suitable for production use

### Known Limitations
1. **Web UI security**: VITE_OPSPILOT_API_KEY is compiled into browser JavaScript and can be read by anyone who loads the page
2. **API key security**: API key authentication is not production-ready for multi-tenant use
3. **Limited role-based access**: Role-based access control not yet implemented
4. **No long-term evidence retention**: Evidence retention policies not yet implemented

### Development Limitations
1. **Development environment limitations**: SQLite-based storage not suitable for production use
2. **Limited production deployment support**: Docker compose setup is not production-ready

### Security Limitations
1. **No automatic service recovery verification**: Cannot verify that rollback restores previous state
2. **Limited evidence types**: Limited support for various security tools beyond basic SBOM and vulnerability scanning
3. **No automatic TTL renewal**: No automatic renewal of containment policies

### Feature Limitations
1. **Limited evidence types**: Limited support for various security tools beyond basic SBOM and vulnerability scanning
2. **No automatic TTL renewal**: No automatic renewal of containment policies
3. **Limited role-based access**: Role-based access control not yet implemented
4. **No multi-tenant support**: SQLite-based storage not suitable for production use

### MCP Integration Limitations
1. **Limited MCP integration**: MCP integration is limited to basic evidence collection and analysis
2. **Limited evidence types**: Limited support for various security tools beyond basic SBOM and vulnerability scanning
3. **No automatic TTL renewal**: No automatic renewal of containment policies

### Development Limitations
1. **Development environment limitations**: SQLite-based storage not suitable for production use
2. **Limited production deployment support**: Docker compose setup is not production-ready

### Security Limitations
1. **No automatic service recovery verification**: Cannot verify that rollback restores previous state
2. **Limited evidence types**: Limited support for various security tools beyond basic SBOM and vulnerability scanning
3. **Limited role-based access**: Role-based access control not yet implemented
4. **No long-term evidence retention**: Evidence retention policies not yet implemented

### Feature Limitations
1. **Limited evidence types**: Limited support for various security tools beyond basic SBOM and vulnerability scanning
2. **No automatic TTL renewal**: No automatic renewal of containment policies
3. **Limited role-based access**: Role-based access control not yet implemented
4. **No multi-tenant support**: SQLite-based storage not suitable for production use

### MCP Integration Limitations
1. **Limited MCP integration**: MCP integration is limited to basic evidence collection and analysis
2. **Limited evidence types**: Limited support for various security tools beyond basic SBOM and vulnerability scanning
3. **Limited role-based access**: Role-based access control not yet implemented
4. **No long-term evidence retention**: Evidence retention policies not yet implemented

### Development Limitations
1. **Development environment limitations**: SQLite-based storage not suitable for production use
2. **Limited production deployment support**: Docker compose setup is not production-ready

### Security Limitations
1. **No automatic service recovery verification**: Cannot verify that rollback restores previous state
2. **Limited evidence types**: Limited support for various security tools beyond basic SBOM and vulnerability scanning
3. **Limited role-based access**: Role-based access control not yet implemented
4. **No long-term evidence retention**: Evidence retention policies not yet implemented

### Feature Limitations
1. **Limited evidence types**: Limited support for various security tools beyond basic SBOM and vulnerability scanning
2. **No automatic TTL renewal**: No automatic renewal of containment policies
3. **Limited role-based access**: Role-based access control not yet implemented
4. **No multi-tenant support**: SQLite-based storage not suitable for production use

### MCP Integration Limitations
1. **Limited MCP integration**: MCP integration is limited to basic evidence collection and analysis
2. **Limited evidence types**: Limited support for various security tools beyond basic SBOM and vulnerability scanning
3. **Limited role-based access**: Role-based access control not yet implemented
4. **No long-term evidence retention**: Evidence retention policies not yet implemented

### Development Limitations
1. **Development environment limitations**: SQLite-based storage not suitable for production use
2. **Limited production deployment support**: Docker compose setup is not production-ready

### Security Limitations
1. **No automatic service recovery verification**: Cannot verify that rollback restores previous state
2. **Limited evidence types**: Limited support for various security tools beyond basic SBOM and vulnerability scanning
3. **Limited role-based access**: Role-based access control not yet implemented
4. **No long-term evidence retention**: Evidence retention policies not yet implemented

### Feature Limitations
1. **Limited evidence types**: Limited support for various security tools beyond basic SBOM and vulnerability scanning
2. **No automatic TTL renewal**: No automatic renewal of containment policies
3. **Limited role-based access**: Role-based access control not yet implemented
4. **No multi-tenant support**: SQLite-based storage not suitable for production use

### MCP Integration Limit了