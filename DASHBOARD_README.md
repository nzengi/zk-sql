# ZK-SQL Web Dashboard

## Overview

The ZK-SQL Web Dashboard provides a modern, responsive web interface for managing and monitoring your ZK-SQL deployment. Built with real-time metrics, interactive charts, and comprehensive management tools.

## Features

### 🎯 System Overview
- **Real-time Metrics**: Live system performance indicators
- **Health Status**: Component health monitoring with alerts
- **Quick Actions**: Common management tasks with one-click execution
- **Activity Feed**: Recent system events and changes

### 🔧 Circuit Management
- **Circuit Registry**: Browse and manage ZK circuits
- **Version Control**: Circuit versioning and compatibility
- **Performance Analytics**: Circuit usage statistics
- **Add/Update Circuits**: GUI for circuit management

### ☁️ Deployment Monitoring
- **Instance Status**: Real-time deployment health
- **Auto Scaling**: Scale controls with visual feedback
- **Load Balancing**: Traffic distribution monitoring
- **Resource Usage**: CPU, memory, and network metrics

### 📊 Monitoring & Analytics
- **Performance Charts**: Interactive time-series graphs
- **System Health**: Component status with detailed diagnostics
- **Alert Management**: Active alerts and resolution tracking
- **Custom Metrics**: Extensible metric collection

### 🧪 Test Suite Dashboard
- **Test Execution**: Run tests with visual progress
- **Results Visualization**: Test results with detailed reports
- **Performance Benchmarks**: Historical performance data
- **Coverage Metrics**: Test coverage analytics

### 📚 API Documentation
- **Interactive Docs**: Live API documentation
- **Request/Response Examples**: Sample payloads and responses
- **Authentication Guide**: API key and consent token usage
- **Error Reference**: Common error codes and troubleshooting

## Quick Start

### Start the Dashboard

```bash
# Start API server first (if not already running)
zk-sql serve --addr 127.0.0.1:8080

# Start dashboard server
zk-sql dashboard --addr 127.0.0.1:3000 --api-url http://127.0.0.1:8080
```

### Access the Dashboard

Open your browser and navigate to: **http://127.0.0.1:3000**

## Dashboard Pages

### 1. System Overview (`/`)

The main dashboard page provides:
- **Key Metrics Cards**: Requests/min, response time, active instances, system health
- **Recent Activity**: Timeline of system events
- **Quick Actions**: Fast access to common tasks
- **Status Overview**: High-level system status

### 2. Circuit Management (`/circuits`)

Manage ZK circuits:
- **Circuit Types**: Aggregation, Join, Window Function, Selection, Validation
- **Version Management**: Active versions, compatibility status
- **Usage Statistics**: Proof generation counts, performance metrics
- **Circuit Operations**: Add, update, activate/deactivate circuits

### 3. Deployment (`/deployment`)

Monitor and manage deployments:
- **Instance Overview**: API servers, provers, verifiers
- **Health Status**: Individual instance health with diagnostics
- **Scaling Controls**: Manual scaling with +/- buttons
- **Resource Monitoring**: CPU, memory, and connection metrics

### 4. Monitoring (`/monitoring`)

Real-time monitoring:
- **Performance Trends**: Charts showing system performance over time
- **System Health**: Component status with health indicators
- **Active Alerts**: Current alerts with severity levels
- **Custom Dashboards**: Extensible monitoring panels

### 5. Tests (`/tests`)

Test management interface:
- **Test Categories**: Unit, Integration, Performance tests
- **Execution Status**: Running, passed, failed test counts
- **Recent Runs**: Historical test execution results
- **Benchmark Results**: Performance comparison charts

### 6. API Documentation (`/api-docs`)

Interactive API documentation:
- **Endpoint Reference**: All available API endpoints
- **Request Examples**: Sample requests with proper formatting
- **Response Schemas**: Expected response structures
- **Authentication**: API key and consent token usage
- **Error Codes**: Common errors and troubleshooting

## Technical Architecture

### Frontend
- **Framework**: HTML/CSS/JavaScript with Tailwind CSS
- **Icons**: Font Awesome icon library
- **Charts**: Chart.js for data visualization
- **Responsive**: Mobile-first responsive design

### Backend
- **Web Server**: Axum (Rust web framework)
- **Templating**: Maud for HTML generation
- **Real-time Updates**: WebSocket support for live data
- **Session Management**: Tower sessions for user state

### Data Flow
```
User Browser → Dashboard Server → API Server → Database/Metrics
       ↓              ↓              ↓              ↓
   HTML/CSS/JS → Axum Routes → REST API → ZK-SQL Engine
```

## Configuration

### Dashboard Server Options

```bash
zk-sql dashboard [OPTIONS]

OPTIONS:
    -a, --addr <ADDR>        Dashboard server address [default: 127.0.0.1:3000]
        --api-url <API_URL>  API server URL for data fetching [default: http://127.0.0.1:8080]
    -h, --help               Print help information
```

### Environment Variables

```bash
# Dashboard configuration
ZKSQL_DASHBOARD_HOST=127.0.0.1
ZKSQL_DASHBOARD_PORT=3000
ZKSQL_API_URL=http://127.0.0.1:8080

# Security settings
ZKSQL_DASHBOARD_SECRET_KEY=your-secret-key-here
ZKSQL_SESSION_TIMEOUT=3600

# Feature flags
ZKSQL_ENABLE_REALTIME_UPDATES=true
ZKSQL_ENABLE_ADVANCED_METRICS=true
```

## Security Features

### Authentication
- **Session Management**: Secure session handling with expiration
- **API Key Integration**: Seamless integration with API authentication
- **Role-based Access**: Different permission levels for users

### Privacy & Compliance
- **Consent Token Display**: GDPR-compliant consent management
- **Audit Logging**: All dashboard actions are logged
- **Data Masking**: Sensitive data is properly masked in UI

### Network Security
- **HTTPS Support**: SSL/TLS encryption for production
- **CORS Configuration**: Configurable cross-origin policies
- **Rate Limiting**: Protection against abuse

## Customization

### Adding New Dashboard Pages

1. Create a new route handler function in `dashboard.rs`
2. Add the route to `create_dashboard_router()`
3. Update the navigation menu in the layout
4. Add navigation items to page handlers

### Custom Metrics

```rust
// Add custom metric to dashboard
let custom_metric = metrics.create_custom_metric(
    "zk_sql_custom_metric".to_string(),
    "Custom metric description".to_string(),
    MetricType::Gauge,
).await?;
```

### Real-time Updates

The dashboard supports WebSocket connections for real-time updates:

```javascript
// Connect to WebSocket for real-time updates
const ws = new WebSocket('ws://localhost:3000/ws/metrics');

ws.onmessage = function(event) {
    const data = JSON.parse(event.data);
    updateDashboard(data);
};
```

## Performance Optimization

### Frontend Optimizations
- **Lazy Loading**: Components load on demand
- **Caching**: Browser caching for static assets
- **Minification**: Optimized CSS and JavaScript
- **CDN Integration**: External libraries served via CDN

### Backend Optimizations
- **Connection Pooling**: Efficient database connections
- **Response Caching**: Cached API responses
- **Async Processing**: Non-blocking request handling
- **Memory Management**: Optimized memory usage

## Troubleshooting

### Common Issues

#### Dashboard Not Loading
```bash
# Check if dashboard server is running
curl http://127.0.0.1:3000/health

# Check API server connectivity
curl http://127.0.0.1:8080/health
```

#### Slow Performance
```bash
# Enable performance profiling
export RUST_LOG=debug
zk-sql dashboard --addr 127.0.0.1:3000

# Check system resources
top -p $(pgrep zk-sql)
```

#### WebSocket Issues
```bash
# Check WebSocket connectivity
wscat -c ws://127.0.0.1:3000/ws/metrics

# Verify firewall settings
sudo ufw status
```

## Development

### Local Development Setup

```bash
# Clone repository
git clone https://github.com/your-org/zk-sql.git
cd zk-sql

# Install dependencies
cargo build

# Start development servers
# Terminal 1: API server
zk-sql serve --addr 127.0.0.1:8080

# Terminal 2: Dashboard server
zk-sql dashboard --addr 127.0.0.1:3000 --api-url http://127.0.0.1:8080

# Terminal 3: Run tests
zk-sql test --test-type all
```

### Contributing

1. **Fork the repository**
2. **Create a feature branch**: `git checkout -b feature/new-dashboard-page`
3. **Make your changes**
4. **Add tests**: Ensure new functionality is tested
5. **Update documentation**: Update this README if needed
6. **Submit a pull request**

### Testing Dashboard Changes

```bash
# Run unit tests
cargo test --package zk-sql --lib dashboard

# Run integration tests
zk-sql test --test-type integration

# Manual testing
# 1. Start servers as above
# 2. Open browser to http://127.0.0.1:3000
# 3. Test all functionality manually
# 4. Check browser console for errors
```

## Production Deployment

### Docker Deployment

```dockerfile
# Dockerfile for dashboard
FROM rust:1.70-slim AS builder
COPY . /app
RUN cargo build --release --bin zk-sql

FROM debian:bullseye-slim
COPY --from=builder /app/target/release/zk-sql /usr/local/bin/
EXPOSE 3000
CMD ["zk-sql", "dashboard", "--addr", "0.0.0.0:3000"]
```

### Kubernetes Deployment

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: zk-sql-dashboard
spec:
  replicas: 2
  selector:
    matchLabels:
      app: zk-sql-dashboard
  template:
    metadata:
      labels:
        app: zk-sql-dashboard
    spec:
      containers:
      - name: dashboard
        image: zk-sql:latest
        command: ["zk-sql", "dashboard", "--addr", "0.0.0.0:3000"]
        ports:
        - containerPort: 3000
        env:
        - name: ZKSQL_API_URL
          value: "http://zk-sql-api:8080"
---
apiVersion: v1
kind: Service
metadata:
  name: zk-sql-dashboard
spec:
  selector:
    app: zk-sql-dashboard
  ports:
    - port: 3000
      targetPort: 3000
  type: LoadBalancer
```

### Load Balancing

```nginx
# Nginx configuration for dashboard load balancing
upstream dashboard_backend {
    server dashboard-1:3000;
    server dashboard-2:3000;
}

server {
    listen 80;
    server_name dashboard.your-domain.com;

    location / {
        proxy_pass http://dashboard_backend;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }

    # WebSocket support for real-time updates
    location /ws/ {
        proxy_pass http://dashboard_backend;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
    }
}
```

## Support

### Documentation
- [API Documentation](http://127.0.0.1:3000/api-docs) (when running)
- [ZK-SQL Main Documentation](../README.md)
- [Troubleshooting Guide](./TROUBLESHOOTING.md)

### Community
- **GitHub Issues**: Bug reports and feature requests
- **Discussions**: General questions and community support
- **Slack**: Real-time community chat

### Enterprise Support
- **Email**: enterprise@zk-sql.com
- **Phone**: +1 (555) 123-4567
- **Priority Support**: 24/7 dedicated support team

---

## Roadmap

### Planned Features
- **Real-time WebSocket Updates**: Live dashboard updates
- **Advanced Analytics**: Machine learning insights
- **Custom Dashboards**: User-configurable layouts
- **Multi-tenant Support**: Organization-based isolation
- **Mobile App**: iOS/Android companion apps
- **API Rate Limiting UI**: Visual rate limit management
- **Audit Logs**: Comprehensive action logging
- **Backup/Restore UI**: Data management interface

### Performance Improvements
- **Progressive Web App**: Offline functionality
- **Service Worker**: Background sync and caching
- **WebAssembly**: Client-side ZK proof verification
- **GraphQL API**: Efficient data fetching
- **HTTP/2 Push**: Optimized asset delivery

The ZK-SQL Dashboard represents the future of privacy-preserving data management interfaces, combining cutting-edge cryptography with modern web technologies.
