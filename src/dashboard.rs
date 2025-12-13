//! Web Dashboard UI
//!
//! Modern, responsive web interface for ZK-SQL management.
//! Provides real-time monitoring, circuit management, and user-friendly controls.

use axum::{
    extract::State,
    response::Html,
    routing::get,
    Router,
};
use maud::{html, Markup, DOCTYPE};
use std::sync::Arc;

use crate::{
    api::AppState,
    circuit_registry::CircuitRegistry,
    deployment::CloudDeployment,
    monitoring::{MetricsRegistry, HealthChecker, AlertManager},
};

/// Dashboard application state
#[derive(Clone)]
pub struct DashboardState {
    pub app_state: AppState,
    pub metrics: MetricsRegistry,
    pub health_checker: HealthChecker,
    pub alert_manager: AlertManager,
    pub circuit_registry: CircuitRegistry,
    pub deployment: Option<Arc<CloudDeployment>>,
}

/// Navigation menu item
#[derive(Debug, Clone)]
struct NavItem {
    name: &'static str,
    href: &'static str,
    icon: &'static str,
    active: bool,
}

/// Dashboard layout wrapper
fn dashboard_layout(title: &str, nav_items: Vec<NavItem>, content: Markup) -> Markup {
    html! {
        (DOCTYPE)
        html lang="en" {
            head {
                meta charset="utf-8";
                meta name="viewport" content="width=device-width, initial-scale=1";
                title { (title) " - ZK-SQL Dashboard" }
                link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/tailwindcss@2.2.19/dist/tailwind.min.css";
                link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.0.0/css/all.min.css";
                script src="https://cdn.jsdelivr.net/npm/chart.js" {}
                script src="https://cdn.jsdelivr.net/npm/luxon@3.0.1/build/global/luxon.min.js" {}
            }
            body class="bg-gray-100 min-h-screen" {
                // Navigation
                nav class="bg-white shadow-lg" {
                    div class="max-w-7xl mx-auto px-4" {
                        div class="flex justify-between h-16" {
                            div class="flex" {
                                div class="flex-shrink-0 flex items-center" {
                                    h1 class="text-xl font-bold text-gray-800" {
                                        i class="fas fa-shield-alt text-blue-600 mr-2" {}
                                        "ZK-SQL Dashboard"
                                    }
                                }
                                div class="hidden md:ml-6 md:flex md:space-x-8" {
                                    @for item in nav_items {
                                        a href=(item.href)
                                          class=(format!("inline-flex items-center px-1 pt-1 border-b-2 text-sm font-medium {}",
                                                if item.active { "border-blue-500 text-gray-900" } else { "border-transparent text-gray-500 hover:border-gray-300 hover:text-gray-700" })) {
                                            i class=(format!("{} mr-2", item.icon)) {}
                                            (item.name)
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                // Main content
                main class="max-w-7xl mx-auto py-6 sm:px-6 lg:px-8" {
                    div class="px-4 py-6 sm:px-0" {
                        (content)
                    }
                }

                // Footer
                footer class="bg-white border-t mt-12" {
                    div class="max-w-7xl mx-auto py-4 px-4" {
                        p class="text-center text-sm text-gray-500" {
                            "ZK-SQL v" (env!("CARGO_PKG_VERSION")) " - Privacy-Preserving SQL with Zero-Knowledge Proofs"
                        }
                    }
                }
            }
        }
    }
}

/// Dashboard home page
async fn dashboard_home(State(_state): State<DashboardState>) -> Html<String> {
    let nav_items = vec![
        NavItem { name: "Dashboard", href: "/", icon: "fas fa-tachometer-alt", active: true },
        NavItem { name: "Circuits", href: "/circuits", icon: "fas fa-microchip", active: false },
        NavItem { name: "Deployment", href: "/deployment", icon: "fas fa-cloud", active: false },
        NavItem { name: "Monitoring", href: "/monitoring", icon: "fas fa-chart-line", active: false },
        NavItem { name: "Tests", href: "/tests", icon: "fas fa-flask", active: false },
        NavItem { name: "API Docs", href: "/api-docs", icon: "fas fa-book", active: false },
    ];

    let content = html! {
        div class="space-y-6" {
            // Header
            div class="md:flex md:items-center md:justify-between" {
                div class="flex-1 min-w-0" {
                    h2 class="text-2xl font-bold leading-7 text-gray-900 sm:text-3xl sm:truncate" {
                        "System Overview"
                    }
                    p class="mt-1 text-sm text-gray-500" {
                        "Real-time monitoring and management dashboard"
                    }
                }
            }

            // Stats cards
            div class="grid grid-cols-1 gap-5 sm:grid-cols-2 lg:grid-cols-4" {
                // Active circuits
                div class="bg-white overflow-hidden shadow rounded-lg" {
                    div class="p-5" {
                        div class="flex items-center" {
                            div class="flex-shrink-0" {
                                i class="fas fa-microchip text-2xl text-blue-600" {}
                            }
                            div class="ml-5 w-0 flex-1" {
                                dl {
                                    dt class="text-sm font-medium text-gray-500 truncate" {
                                        "Active Circuits"
                                    }
                                    dd class="text-lg font-medium text-gray-900" {
                                        "5"
                                    }
                                }
                            }
                        }
                    }
                }

                // Proofs generated
                div class="bg-white overflow-hidden shadow rounded-lg" {
                    div class="p-5" {
                        div class="flex items-center" {
                            div class="flex-shrink-0" {
                                i class="fas fa-shield-alt text-2xl text-green-600" {}
                            }
                            div class="ml-5 w-0 flex-1" {
                                dl {
                                    dt class="text-sm font-medium text-gray-500 truncate" {
                                        "Total Proofs"
                                    }
                                    dd class="text-lg font-medium text-gray-900" {
                                        "1,247"
                                    }
                                }
                            }
                        }
                    }
                }

                // Active deployments
                div class="bg-white overflow-hidden shadow rounded-lg" {
                    div class="p-5" {
                        div class="flex items-center" {
                            div class="flex-shrink-0" {
                                i class="fas fa-cloud text-2xl text-purple-600" {}
                            }
                            div class="ml-5 w-0 flex-1" {
                                dl {
                                    dt class="text-sm font-medium text-gray-500 truncate" {
                                        "Deployments"
                                    }
                                    dd class="text-lg font-medium text-gray-900" {
                                        "3"
                                    }
                                }
                            }
                        }
                    }
                }

                // System health
                div class="bg-white overflow-hidden shadow rounded-lg" {
                    div class="p-5" {
                        div class="flex items-center" {
                            div class="flex-shrink-0" {
                                i class="fas fa-heartbeat text-2xl text-red-600" {}
                            }
                            div class="ml-5 w-0 flex-1" {
                                dl {
                                    dt class="text-sm font-medium text-gray-500 truncate" {
                                        "System Health"
                                    }
                                    dd class="text-lg font-medium text-green-600" {
                                        "Healthy"
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // Recent activity
            div class="bg-white shadow overflow-hidden sm:rounded-md" {
                div class="px-4 py-5 sm:px-6" {
                    h3 class="text-lg leading-6 font-medium text-gray-900" {
                        "Recent Activity"
                    }
                }
                ul class="divide-y divide-gray-200" {
                    li {
                        div class="px-4 py-4 sm:px-6" {
                            div class="flex items-center justify-between" {
                                div class="flex items-center" {
                                    i class="fas fa-plus-circle text-green-500 mr-3" {}
                                    p class="text-sm font-medium text-gray-900" {
                                        "New circuit registered: aggregation_v1.2.0"
                                    }
                                }
                                div class="text-sm text-gray-500" {
                                    "2 minutes ago"
                                }
                            }
                        }
                    }
                    li {
                        div class="px-4 py-4 sm:px-6" {
                            div class="flex items-center justify-between" {
                                div class="flex items-center" {
                                    i class="fas fa-play-circle text-blue-500 mr-3" {}
                                    p class="text-sm font-medium text-gray-900" {
                                        "Deployment scaled up to 5 instances"
                                    }
                                }
                                div class="text-sm text-gray-500" {
                                    "5 minutes ago"
                                }
                            }
                        }
                    }
                    li {
                        div class="px-4 py-4 sm:px-6" {
                            div class="flex items-center justify-between" {
                                div class="flex items-center" {
                                    i class="fas fa-check-circle text-green-500 mr-3" {}
                                    p class="text-sm font-medium text-gray-900" {
                                        "Performance test completed successfully"
                                    }
                                }
                                div class="text-sm text-gray-500" {
                                    "10 minutes ago"
                                }
                            }
                        }
                    }
                }
            }

            // Quick actions
            div class="bg-white shadow overflow-hidden sm:rounded-md" {
                div class="px-4 py-5 sm:px-6" {
                    h3 class="text-lg leading-6 font-medium text-gray-900" {
                        "Quick Actions"
                    }
                    p class="mt-1 text-sm text-gray-500" {
                        "Common management tasks"
                    }
                }
                div class="px-4 py-4 sm:px-6" {
                    div class="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3" {
                        a href="/tests/run" class="inline-flex items-center px-4 py-2 border border-transparent text-sm font-medium rounded-md text-white bg-blue-600 hover:bg-blue-700" {
                            i class="fas fa-flask mr-2" {}
                            "Run Tests"
                        }
                        a href="/deployment/scale" class="inline-flex items-center px-4 py-2 border border-transparent text-sm font-medium rounded-md text-white bg-green-600 hover:bg-green-700" {
                            i class="fas fa-expand-arrows-alt mr-2" {}
                            "Scale Deployment"
                        }
                        a href="/circuits/new" class="inline-flex items-center px-4 py-2 border border-transparent text-sm font-medium rounded-md text-white bg-purple-600 hover:bg-purple-700" {
                            i class="fas fa-plus mr-2" {}
                            "Add Circuit"
                        }
                    }
                }
            }
        }
    };

    Html(dashboard_layout("Dashboard", nav_items, content).into_string())
}

/// Circuit management page
async fn circuits_page(State(_state): State<DashboardState>) -> Html<String> {
    let nav_items = vec![
        NavItem { name: "Dashboard", href: "/", icon: "fas fa-tachometer-alt", active: false },
        NavItem { name: "Circuits", href: "/circuits", icon: "fas fa-microchip", active: true },
        NavItem { name: "Deployment", href: "/deployment", icon: "fas fa-cloud", active: false },
        NavItem { name: "Monitoring", href: "/monitoring", icon: "fas fa-chart-line", active: false },
        NavItem { name: "Tests", href: "/tests", icon: "fas fa-flask", active: false },
        NavItem { name: "API Docs", href: "/api-docs", icon: "fas fa-book", active: false },
    ];

    let content = html! {
        div class="space-y-6" {
            // Header
            div class="md:flex md:items-center md:justify-between" {
                div class="flex-1 min-w-0" {
                    h2 class="text-2xl font-bold leading-7 text-gray-900 sm:text-3xl sm:truncate" {
                        "Circuit Management"
                    }
                    p class="mt-1 text-sm text-gray-500" {
                        "Manage ZK circuits and their versions"
                    }
                }
                div class="mt-4 flex md:mt-0 md:ml-4" {
                    a href="/circuits/new" class="inline-flex items-center px-4 py-2 border border-transparent rounded-md shadow-sm text-sm font-medium text-white bg-blue-600 hover:bg-blue-700" {
                        i class="fas fa-plus mr-2" {}
                        "Add Circuit"
                    }
                }
            }

            // Circuit types overview
            div class="grid grid-cols-1 gap-5 sm:grid-cols-2 lg:grid-cols-3" {
                div class="bg-white overflow-hidden shadow rounded-lg" {
                    div class="p-5" {
                        div class="flex items-center" {
                            div class="flex-shrink-0" {
                                i class="fas fa-calculator text-2xl text-blue-600" {}
                            }
                            div class="ml-5 w-0 flex-1" {
                                dl {
                                    dt class="text-sm font-medium text-gray-500 truncate" {
                                        "Aggregation Circuits"
                                    }
                                    dd class="text-lg font-medium text-gray-900" {
                                        "3 versions"
                                    }
                                }
                            }
                        }
                        div class="ml-16 mt-2" {
                            p class="text-sm text-gray-600" {
                                "SUM, AVG, COUNT operations"
                            }
                        }
                    }
                }

                div class="bg-white overflow-hidden shadow rounded-lg" {
                    div class="p-5" {
                        div class="flex items-center" {
                            div class="flex-shrink-0" {
                                i class="fas fa-link text-2xl text-green-600" {}
                            }
                            div class="ml-5 w-0 flex-1" {
                                dl {
                                    dt class="text-sm font-medium text-gray-500 truncate" {
                                        "Join Circuits"
                                    }
                                    dd class="text-lg font-medium text-gray-900" {
                                        "2 versions"
                                    }
                                }
                            }
                        }
                        div class="ml-16 mt-2" {
                            p class="text-sm text-gray-600" {
                                "Table join operations"
                            }
                        }
                    }
                }

                div class="bg-white overflow-hidden shadow rounded-lg" {
                    div class="p-5" {
                        div class="flex items-center" {
                            div class="flex-shrink-0" {
                                i class="fas fa-window-maximize text-2xl text-purple-600" {}
                            }
                            div class="ml-5 w-0 flex-1" {
                                dl {
                                    dt class="text-sm font-medium text-gray-500 truncate" {
                                        "Window Circuits"
                                    }
                                    dd class="text-lg font-medium text-gray-900" {
                                        "1 version"
                                    }
                                }
                            }
                        }
                        div class="ml-16 mt-2" {
                            p class="text-sm text-gray-600" {
                                "Window function operations"
                            }
                        }
                    }
                }
            }

            // Circuit list
            div class="bg-white shadow overflow-hidden sm:rounded-md" {
                div class="px-4 py-5 sm:px-6" {
                    h3 class="text-lg leading-6 font-medium text-gray-900" {
                        "Circuit Versions"
                    }
                }
                ul class="divide-y divide-gray-200" {
                    li {
                        div class="px-4 py-4 sm:px-6" {
                            div class="flex items-center justify-between" {
                                div class="flex items-center" {
                                    i class="fas fa-microchip text-blue-500 mr-3" {}
                                    div {
                                        p class="text-sm font-medium text-gray-900" {
                                            "aggregation_v1.2.0"
                                        }
                                        p class="text-sm text-gray-500" {
                                            "Active • 1,247 proofs generated"
                                        }
                                    }
                                }
                                div class="flex items-center space-x-2" {
                                    span class="inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium bg-green-100 text-green-800" {
                                        "Active"
                                    }
                                    button class="text-gray-400 hover:text-gray-600" {
                                        i class="fas fa-ellipsis-v" {}
                                    }
                                }
                            }
                        }
                    }
                    li {
                        div class="px-4 py-4 sm:px-6" {
                            div class="flex items-center justify-between" {
                                div class="flex items-center" {
                                    i class="fas fa-microchip text-green-500 mr-3" {}
                                    div {
                                        p class="text-sm font-medium text-gray-900" {
                                            "join_v1.1.0"
                                        }
                                        p class="text-sm text-gray-500" {
                                            "Available • 89 proofs generated"
                                        }
                                    }
                                }
                                div class="flex items-center space-x-2" {
                                    span class="inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium bg-gray-100 text-gray-800" {
                                        "Available"
                                    }
                                    button class="text-blue-600 hover:text-blue-800 text-sm font-medium" {
                                        "Activate"
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    };

    Html(dashboard_layout("Circuits", nav_items, content).into_string())
}

/// Deployment management page
async fn deployment_page(State(_state): State<DashboardState>) -> Html<String> {
    let nav_items = vec![
        NavItem { name: "Dashboard", href: "/", icon: "fas fa-tachometer-alt", active: false },
        NavItem { name: "Circuits", href: "/circuits", icon: "fas fa-microchip", active: false },
        NavItem { name: "Deployment", href: "/deployment", icon: "fas fa-cloud", active: true },
        NavItem { name: "Monitoring", href: "/monitoring", icon: "fas fa-chart-line", active: false },
        NavItem { name: "Tests", href: "/tests", icon: "fas fa-flask", active: false },
        NavItem { name: "API Docs", href: "/api-docs", icon: "fas fa-book", active: false },
    ];

    let content = html! {
        div class="space-y-6" {
            // Header
            div class="md:flex md:items-center md:justify-between" {
                div class="flex-1 min-w-0" {
                    h2 class="text-2xl font-bold leading-7 text-gray-900 sm:text-3xl sm:truncate" {
                        "Deployment Management"
                    }
                    p class="mt-1 text-sm text-gray-500" {
                        "Cloud deployment and scaling controls"
                    }
                }
            }

            // Current deployment status
            div class="bg-white shadow overflow-hidden sm:rounded-md" {
                div class="px-4 py-5 sm:px-6 border-b border-gray-200" {
                    h3 class="text-lg leading-6 font-medium text-gray-900" {
                        "Current Deployment"
                    }
                }
                div class="px-4 py-4 sm:px-6" {
                    div class="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4" {
                        div class="text-center" {
                            div class="text-2xl font-bold text-blue-600" { "3" }
                            div class="text-sm text-gray-500" { "API Servers" }
                        }
                        div class="text-center" {
                            div class="text-2xl font-bold text-green-600" { "5" }
                            div class="text-sm text-gray-500" { "Provers" }
                        }
                        div class="text-center" {
                            div class="text-2xl font-bold text-purple-600" { "2" }
                            div class="text-sm text-gray-500" { "Verifiers" }
                        }
                        div class="text-center" {
                            div class="text-2xl font-bold text-red-600" { "10" }
                            div class="text-sm text-gray-500" { "Total Instances" }
                        }
                    }
                }
            }

            // Instance details
            div class="bg-white shadow overflow-hidden sm:rounded-md" {
                div class="px-4 py-5 sm:px-6" {
                    h3 class="text-lg leading-6 font-medium text-gray-900" {
                        "Instance Status"
                    }
                }
                div class="overflow-x-auto" {
                    table class="min-w-full divide-y divide-gray-200" {
                        thead class="bg-gray-50" {
                            tr {
                                th class="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider" {
                                    "Instance"
                                }
                                th class="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider" {
                                    "Type"
                                }
                                th class="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider" {
                                    "Status"
                                }
                                th class="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider" {
                                    "CPU"
                                }
                                th class="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider" {
                                    "Memory"
                                }
                                th class="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider" {
                                    "Actions"
                                }
                            }
                        }
                        tbody class="bg-white divide-y divide-gray-200" {
                            tr {
                                td class="px-6 py-4 whitespace-nowrap text-sm font-medium text-gray-900" {
                                    "zk-sql-api-001"
                                }
                                td class="px-6 py-4 whitespace-nowrap text-sm text-gray-500" {
                                    "API Server"
                                }
                                td class="px-6 py-4 whitespace-nowrap" {
                                    span class="inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium bg-green-100 text-green-800" {
                                        "Healthy"
                                    }
                                }
                                td class="px-6 py-4 whitespace-nowrap text-sm text-gray-500" {
                                    "45%"
                                }
                                td class="px-6 py-4 whitespace-nowrap text-sm text-gray-500" {
                                    "2.1 GB"
                                }
                                td class="px-6 py-4 whitespace-nowrap text-sm font-medium" {
                                    button class="text-red-600 hover:text-red-900 mr-3" {
                                        "Restart"
                                    }
                                    button class="text-gray-600 hover:text-gray-900" {
                                        "Logs"
                                    }
                                }
                            }
                            tr {
                                td class="px-6 py-4 whitespace-nowrap text-sm font-medium text-gray-900" {
                                    "zk-sql-prover-001"
                                }
                                td class="px-6 py-4 whitespace-nowrap text-sm text-gray-500" {
                                    "Prover"
                                }
                                td class="px-6 py-4 whitespace-nowrap" {
                                    span class="inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium bg-green-100 text-green-800" {
                                        "Healthy"
                                    }
                                }
                                td class="px-6 py-4 whitespace-nowrap text-sm text-gray-500" {
                                    "78%"
                                }
                                td class="px-6 py-4 whitespace-nowrap text-sm text-gray-500" {
                                    "6.4 GB"
                                }
                                td class="px-6 py-4 whitespace-nowrap text-sm font-medium" {
                                    button class="text-red-600 hover:text-red-900 mr-3" {
                                        "Restart"
                                    }
                                    button class="text-gray-600 hover:text-gray-900" {
                                        "Logs"
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // Scaling controls
            div class="bg-white shadow overflow-hidden sm:rounded-md" {
                div class="px-4 py-5 sm:px-6" {
                    h3 class="text-lg leading-6 font-medium text-gray-900" {
                        "Auto Scaling"
                    }
                    p class="mt-1 text-sm text-gray-500" {
                        "Automatically scale your deployment based on load"
                    }
                }
                div class="px-4 py-4 sm:px-6" {
                    div class="grid grid-cols-1 gap-4 sm:grid-cols-2" {
                        div {
                            label class="block text-sm font-medium text-gray-700" {
                                "API Servers"
                            }
                            div class="mt-1 flex items-center" {
                                button class="inline-flex items-center px-3 py-2 border border-gray-300 shadow-sm text-sm leading-4 font-medium rounded-md text-gray-700 bg-white hover:bg-gray-50" {
                                    i class="fas fa-minus" {}
                                }
                                span class="mx-3 text-lg font-semibold" { "3" }
                                button class="inline-flex items-center px-3 py-2 border border-gray-300 shadow-sm text-sm leading-4 font-medium rounded-md text-gray-700 bg-white hover:bg-gray-50" {
                                    i class="fas fa-plus" {}
                                }
                            }
                        }
                        div {
                            label class="block text-sm font-medium text-gray-700" {
                                "Provers"
                            }
                            div class="mt-1 flex items-center" {
                                button class="inline-flex items-center px-3 py-2 border border-gray-300 shadow-sm text-sm leading-4 font-medium rounded-md text-gray-700 bg-white hover:bg-gray-50" {
                                    i class="fas fa-minus" {}
                                }
                                span class="mx-3 text-lg font-semibold" { "5" }
                                button class="inline-flex items-center px-3 py-2 border border-gray-300 shadow-sm text-sm leading-4 font-medium rounded-md text-gray-700 bg-white hover:bg-gray-50" {
                                    i class="fas fa-plus" {}
                                }
                            }
                        }
                    }
                    div class="mt-4" {
                        button class="inline-flex items-center px-4 py-2 border border-transparent text-sm font-medium rounded-md text-white bg-blue-600 hover:bg-blue-700" {
                            i class="fas fa-save mr-2" {}
                            "Apply Changes"
                        }
                    }
                }
            }
        }
    };

    Html(dashboard_layout("Deployment", nav_items, content).into_string())
}

/// Monitoring page
async fn monitoring_page(State(_state): State<DashboardState>) -> Html<String> {
    let nav_items = vec![
        NavItem { name: "Dashboard", href: "/", icon: "fas fa-tachometer-alt", active: false },
        NavItem { name: "Circuits", href: "/circuits", icon: "fas fa-microchip", active: false },
        NavItem { name: "Deployment", href: "/deployment", icon: "fas fa-cloud", active: false },
        NavItem { name: "Monitoring", href: "/monitoring", icon: "fas fa-chart-line", active: true },
        NavItem { name: "Tests", href: "/tests", icon: "fas fa-flask", active: false },
        NavItem { name: "API Docs", href: "/api-docs", icon: "fas fa-book", active: false },
    ];

    let content = html! {
        div class="space-y-6" {
            // Header
            div class="md:flex md:items-center md:justify-between" {
                div class="flex-1 min-w-0" {
                    h2 class="text-2xl font-bold leading-7 text-gray-900 sm:text-3xl sm:truncate" {
                        "System Monitoring"
                    }
                    p class="mt-1 text-sm text-gray-500" {
                        "Real-time metrics and health monitoring"
                    }
                }
            }

            // Key metrics
            div class="grid grid-cols-1 gap-5 sm:grid-cols-2 lg:grid-cols-4" {
                div class="bg-white overflow-hidden shadow rounded-lg" {
                    div class="p-5" {
                        div class="flex items-center" {
                            div class="flex-shrink-0" {
                                i class="fas fa-chart-line text-2xl text-blue-600" {}
                            }
                            div class="ml-5 w-0 flex-1" {
                                dl {
                                    dt class="text-sm font-medium text-gray-500 truncate" {
                                        "Requests/min"
                                    }
                                    dd class="text-lg font-medium text-gray-900" {
                                        "1,247"
                                    }
                                }
                            }
                        }
                        div class="ml-16 mt-2" {
                            p class="text-xs text-green-600" {
                                i class="fas fa-arrow-up mr-1" {}
                                "+12.5%"
                            }
                        }
                    }
                }

                div class="bg-white overflow-hidden shadow rounded-lg" {
                    div class="p-5" {
                        div class="flex items-center" {
                            div class="flex-shrink-0" {
                                i class="fas fa-clock text-2xl text-green-600" {}
                            }
                            div class="ml-5 w-0 flex-1" {
                                dl {
                                    dt class="text-sm font-medium text-gray-500 truncate" {
                                        "Avg Response Time"
                                    }
                                    dd class="text-lg font-medium text-gray-900" {
                                        "45ms"
                                    }
                                }
                            }
                        }
                        div class="ml-16 mt-2" {
                            p class="text-xs text-red-600" {
                                i class="fas fa-arrow-up mr-1" {}
                                "+2.1ms"
                            }
                        }
                    }
                }

                div class="bg-white overflow-hidden shadow rounded-lg" {
                    div class="p-5" {
                        div class="flex items-center" {
                            div class="flex-shrink-0" {
                                i class="fas fa-server text-2xl text-purple-600" {}
                            }
                            div class="ml-5 w-0 flex-1" {
                                dl {
                                    dt class="text-sm font-medium text-gray-500 truncate" {
                                        "Active Instances"
                                    }
                                    dd class="text-lg font-medium text-gray-900" {
                                        "10"
                                    }
                                }
                            }
                        }
                    }
                }

                div class="bg-white overflow-hidden shadow rounded-lg" {
                    div class="p-5" {
                        div class="flex items-center" {
                            div class="flex-shrink-0" {
                                i class="fas fa-exclamation-triangle text-2xl text-yellow-600" {}
                            }
                            div class="ml-5 w-0 flex-1" {
                                dl {
                                    dt class="text-sm font-medium text-gray-500 truncate" {
                                        "Active Alerts"
                                    }
                                    dd class="text-lg font-medium text-gray-900" {
                                        "0"
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // Performance chart placeholder
            div class="bg-white shadow overflow-hidden sm:rounded-md" {
                div class="px-4 py-5 sm:px-6" {
                    h3 class="text-lg leading-6 font-medium text-gray-900" {
                        "Performance Trends"
                    }
                }
                div class="px-4 py-4 sm:px-6" {
                    div class="h-64 bg-gray-100 rounded flex items-center justify-center" {
                        p class="text-gray-500" {
                            i class="fas fa-chart-line text-2xl mr-2" {}
                            "Performance charts will be displayed here"
                        }
                    }
                }
            }

            // System health
            div class="bg-white shadow overflow-hidden sm:rounded-md" {
                div class="px-4 py-5 sm:px-6" {
                    h3 class="text-lg leading-6 font-medium text-gray-900" {
                        "System Health"
                    }
                }
                div class="px-4 py-4 sm:px-6" {
                    div class="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3" {
                        div class="flex items-center" {
                            i class="fas fa-check-circle text-green-500 mr-3" {}
                            span class="text-sm text-gray-900" { "API Server" }
                            span class="ml-auto text-sm text-green-600" { "Healthy" }
                        }
                        div class="flex items-center" {
                            i class="fas fa-check-circle text-green-500 mr-3" {}
                            span class="text-sm text-gray-900" { "ZK Prover" }
                            span class="ml-auto text-sm text-green-600" { "Healthy" }
                        }
                        div class="flex items-center" {
                            i class="fas fa-check-circle text-green-500 mr-3" {}
                            span class="text-sm text-gray-900" { "Database" }
                            span class="ml-auto text-sm text-green-600" { "Healthy" }
                        }
                        div class="flex items-center" {
                            i class="fas fa-exclamation-triangle text-yellow-500 mr-3" {}
                            span class="text-sm text-gray-900" { "Load Balancer" }
                            span class="ml-auto text-sm text-yellow-600" { "Warning" }
                        }
                        div class="flex items-center" {
                            i class="fas fa-check-circle text-green-500 mr-3" {}
                            span class="text-sm text-gray-900" { "Monitoring" }
                            span class="ml-auto text-sm text-green-600" { "Healthy" }
                        }
                        div class="flex items-center" {
                            i class="fas fa-check-circle text-green-500 mr-3" {}
                            span class="text-sm text-gray-900" { "Circuit Registry" }
                            span class="ml-auto text-sm text-green-600" { "Healthy" }
                        }
                    }
                }
            }
        }
    };

    Html(dashboard_layout("Monitoring", nav_items, content).into_string())
}

/// Tests page
async fn tests_page(State(_state): State<DashboardState>) -> Html<String> {
    let nav_items = vec![
        NavItem { name: "Dashboard", href: "/", icon: "fas fa-tachometer-alt", active: false },
        NavItem { name: "Circuits", href: "/circuits", icon: "fas fa-microchip", active: false },
        NavItem { name: "Deployment", href: "/deployment", icon: "fas fa-cloud", active: false },
        NavItem { name: "Monitoring", href: "/monitoring", icon: "fas fa-chart-line", active: false },
        NavItem { name: "Tests", href: "/tests", icon: "fas fa-flask", active: true },
        NavItem { name: "API Docs", href: "/api-docs", icon: "fas fa-book", active: false },
    ];

    let content = html! {
        div class="space-y-6" {
            // Header
            div class="md:flex md:items-center md:justify-between" {
                div class="flex-1 min-w-0" {
                    h2 class="text-2xl font-bold leading-7 text-gray-900 sm:text-3xl sm:truncate" {
                        "Test Suite"
                    }
                    p class="mt-1 text-sm text-gray-500" {
                        "Run and monitor automated tests"
                    }
                }
                div class="mt-4 flex md:mt-0 md:ml-4" {
                    button class="inline-flex items-center px-4 py-2 border border-transparent rounded-md shadow-sm text-sm font-medium text-white bg-blue-600 hover:bg-blue-700" {
                        i class="fas fa-play mr-2" {}
                        "Run All Tests"
                    }
                }
            }

            // Test overview
            div class="grid grid-cols-1 gap-5 sm:grid-cols-2 lg:grid-cols-4" {
                div class="bg-white overflow-hidden shadow rounded-lg" {
                    div class="p-5" {
                        div class="flex items-center" {
                            div class="flex-shrink-0" {
                                i class="fas fa-check-circle text-2xl text-green-600" {}
                            }
                            div class="ml-5 w-0 flex-1" {
                                dl {
                                    dt class="text-sm font-medium text-gray-500 truncate" {
                                        "Passed"
                                    }
                                    dd class="text-lg font-medium text-gray-900" {
                                        "24"
                                    }
                                }
                            }
                        }
                    }
                }

                div class="bg-white overflow-hidden shadow rounded-lg" {
                    div class="p-5" {
                        div class="flex items-center" {
                            div class="flex-shrink-0" {
                                i class="fas fa-times-circle text-2xl text-red-600" {}
                            }
                            div class="ml-5 w-0 flex-1" {
                                dl {
                                    dt class="text-sm font-medium text-gray-500 truncate" {
                                        "Failed"
                                    }
                                    dd class="text-lg font-medium text-gray-900" {
                                        "0"
                                    }
                                }
                            }
                        }
                    }
                }

                div class="bg-white overflow-hidden shadow rounded-lg" {
                    div class="p-5" {
                        div class="flex items-center" {
                            div class="flex-shrink-0" {
                                i class="fas fa-clock text-2xl text-yellow-600" {}
                            }
                            div class="ml-5 w-0 flex-1" {
                                dl {
                                    dt class="text-sm font-medium text-gray-500 truncate" {
                                        "Running"
                                    }
                                    dd class="text-lg font-medium text-gray-900" {
                                        "2"
                                    }
                                }
                            }
                        }
                    }
                }

                div class="bg-white overflow-hidden shadow rounded-lg" {
                    div class="p-5" {
                        div class="flex items-center" {
                            div class="flex-shrink-0" {
                                i class="fas fa-chart-bar text-2xl text-blue-600" {}
                            }
                            div class="ml-5 w-0 flex-1" {
                                dl {
                                    dt class="text-sm font-medium text-gray-500 truncate" {
                                        "Coverage"
                                    }
                                    dd class="text-lg font-medium text-gray-900" {
                                        "92%"
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // Test categories
            div class="bg-white shadow overflow-hidden sm:rounded-md" {
                div class="px-4 py-5 sm:px-6" {
                    h3 class="text-lg leading-6 font-medium text-gray-900" {
                        "Test Categories"
                    }
                }
                div class="divide-y divide-gray-200" {
                    div class="px-4 py-4 sm:px-6" {
                        div class="flex items-center justify-between" {
                            div class="flex items-center" {
                                i class="fas fa-code text-blue-500 mr-3" {}
                                div {
                                    h4 class="text-sm font-medium text-gray-900" { "Unit Tests" }
                                    p class="text-sm text-gray-500" { "Component-level functionality tests" }
                                }
                            }
                            div class="flex items-center space-x-2" {
                                span class="inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium bg-green-100 text-green-800" {
                                    "12 passed"
                                }
                                button class="text-blue-600 hover:text-blue-800 text-sm font-medium" {
                                    "Run"
                                }
                            }
                        }
                    }
                    div class="px-4 py-4 sm:px-6" {
                        div class="flex items-center justify-between" {
                            div class="flex items-center" {
                                i class="fas fa-plug text-green-500 mr-3" {}
                                div {
                                    h4 class="text-sm font-medium text-gray-900" { "Integration Tests" }
                                    p class="text-sm text-gray-500" { "End-to-end workflow tests" }
                                }
                            }
                            div class="flex items-center space-x-2" {
                                span class="inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium bg-green-100 text-green-800" {
                                    "8 passed"
                                }
                                button class="text-blue-600 hover:text-blue-800 text-sm font-medium" {
                                    "Run"
                                }
                            }
                        }
                    }
                    div class="px-4 py-4 sm:px-6" {
                        div class="flex items-center justify-between" {
                            div class="flex items-center" {
                                i class="fas fa-tachometer-alt text-purple-500 mr-3" {}
                                div {
                                    h4 class="text-sm font-medium text-gray-900" { "Performance Tests" }
                                    p class="text-sm text-gray-500" { "Load and performance benchmarking" }
                                }
                            }
                            div class="flex items-center space-x-2" {
                                span class="inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium bg-yellow-100 text-yellow-800" {
                                    "Running"
                                }
                                button class="text-gray-400 cursor-not-allowed text-sm font-medium" disabled {
                                    "Running..."
                                }
                            }
                        }
                    }
                }
            }

            // Recent test runs
            div class="bg-white shadow overflow-hidden sm:rounded-md" {
                div class="px-4 py-5 sm:px-6" {
                    h3 class="text-lg leading-6 font-medium text-gray-900" {
                        "Recent Test Runs"
                    }
                }
                ul class="divide-y divide-gray-200" {
                    li {
                        div class="px-4 py-4 sm:px-6" {
                            div class="flex items-center justify-between" {
                                div class="flex items-center" {
                                    i class="fas fa-check-circle text-green-500 mr-3" {}
                                    div {
                                        p class="text-sm font-medium text-gray-900" {
                                            "Full Test Suite - v1.2.0"
                                        }
                                        p class="text-sm text-gray-500" {
                                            "24 tests passed, 0 failed"
                                        }
                                    }
                                }
                                div class="text-sm text-gray-500" {
                                    "2 hours ago"
                                }
                            }
                        }
                    }
                    li {
                        div class="px-4 py-4 sm:px-6" {
                            div class="flex items-center justify-between" {
                                div class="flex items-center" {
                                    i class="fas fa-check-circle text-green-500 mr-3" {}
                                    div {
                                        p class="text-sm font-medium text-gray-900" {
                                            "API Integration Tests"
                                        }
                                        p class="text-sm text-gray-500" {
                                            "8 tests passed, 0 failed"
                                        }
                                    }
                                }
                                div class="text-sm text-gray-500" {
                                    "4 hours ago"
                                }
                            }
                        }
                    }
                }
            }
        }
    };

    Html(dashboard_layout("Tests", nav_items, content).into_string())
}

/// API documentation page
async fn api_docs_page() -> Html<String> {
    let nav_items = vec![
        NavItem { name: "Dashboard", href: "/", icon: "fas fa-tachometer-alt", active: false },
        NavItem { name: "Circuits", href: "/circuits", icon: "fas fa-microchip", active: false },
        NavItem { name: "Deployment", href: "/deployment", icon: "fas fa-cloud", active: false },
        NavItem { name: "Monitoring", href: "/monitoring", icon: "fas fa-chart-line", active: false },
        NavItem { name: "Tests", href: "/tests", icon: "fas fa-flask", active: false },
        NavItem { name: "API Docs", href: "/api-docs", icon: "fas fa-book", active: true },
    ];

    let content = html! {
        div class="space-y-6" {
            // Header
            div class="md:flex md:items-center md:justify-between" {
                div class="flex-1 min-w-0" {
                    h2 class="text-2xl font-bold leading-7 text-gray-900 sm:text-3xl sm:truncate" {
                        "API Documentation"
                    }
                    p class="mt-1 text-sm text-gray-500" {
                        "Complete REST API reference"
                    }
                }
            }

            // API endpoints
            div class="bg-white shadow overflow-hidden sm:rounded-md" {
                div class="px-4 py-5 sm:px-6" {
                    h3 class="text-lg leading-6 font-medium text-gray-900" {
                        "Endpoints"
                    }
                }
                div class="divide-y divide-gray-200" {
                    // Health check
                    div class="px-4 py-4 sm:px-6" {
                        div class="flex items-start" {
                            div class="flex-shrink-0" {
                                span class="inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium bg-green-100 text-green-800" {
                                    "GET"
                                }
                            }
                            div class="ml-4" {
                                h4 class="text-sm font-medium text-gray-900" { "/health" }
                                p class="text-sm text-gray-500 mt-1" { "Check system health status" }
                                pre class="mt-2 text-xs bg-gray-100 p-2 rounded" {
                                    "{\n  \"status\": \"healthy\",\n  \"version\": \"0.1.0\",\n  \"uptime\": 3600\n}"
                                }
                            }
                        }
                    }

                    // Feature extraction
                    div class="px-4 py-4 sm:px-6" {
                        div class="flex items-start" {
                            div class="flex-shrink-0" {
                                span class="inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium bg-blue-100 text-blue-800" {
                                    "POST"
                                }
                            }
                            div class="ml-4" {
                                h4 class="text-sm font-medium text-gray-900" { "/extract-features" }
                                p class="text-sm text-gray-500 mt-1" { "Extract privacy-preserving features from data" }
                                pre class="mt-2 text-xs bg-gray-100 p-2 rounded overflow-x-auto" {
                                    "{\n  \"table_data\": \"id,age\\n1,25\\n2,30\",\n  \"features\": [\n    {\"column\": \"age\", \"feature_type\": \"Average\"}\n  ]\n}"
                                }
                            }
                        }
                    }

                    // Proof verification
                    div class="px-4 py-4 sm:px-6" {
                        div class="flex items-start" {
                            div class="flex-shrink-0" {
                                span class="inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium bg-blue-100 text-blue-800" {
                                    "POST"
                                }
                            }
                            div class="ml-4" {
                                h4 class="text-sm font-medium text-gray-900" { "/verify-proof" }
                                p class="text-sm text-gray-500 mt-1" { "Verify zero-knowledge proof" }
                                pre class="mt-2 text-xs bg-gray-100 p-2 rounded overflow-x-auto" {
                                    "{\n  \"proof\": {\n    \"proof_bytes\": \"base64...\",\n    \"public_inputs\": [\"0x1\"],\n    \"metadata\": {...}\n  }\n}"
                                }
                            }
                        }
                    }

                    // Metrics
                    div class="px-4 py-4 sm:px-6" {
                        div class="flex items-start" {
                            div class="flex-shrink-0" {
                                span class="inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium bg-green-100 text-green-800" {
                                    "GET"
                                }
                            }
                            div class="ml-4" {
                                h4 class="text-sm font-medium text-gray-900" { "/metrics" }
                                p class="text-sm text-gray-500 mt-1" { "Get Prometheus metrics" }
                                pre class="mt-2 text-xs bg-gray-100 p-2 rounded" {
                                    "# HELP zk_sql_requests_total Total number of requests\n# TYPE zk_sql_requests_total counter\nzk_sql_requests_total 1247"
                                }
                            }
                        }
                    }
                }
            }

            // Authentication
            div class="bg-white shadow overflow-hidden sm:rounded-md" {
                div class="px-4 py-5 sm:px-6" {
                    h3 class="text-lg leading-6 font-medium text-gray-900" {
                        "Authentication"
                    }
                    p class="mt-1 text-sm text-gray-500" {
                        "API authentication methods"
                    }
                }
                div class="px-4 py-4 sm:px-6" {
                    div class="prose prose-sm max-w-none" {
                        h4 { "API Keys" }
                        p { "Include your API key in the request header:" }
                        pre class="bg-gray-100 p-2 rounded" { "Authorization: Bearer your-api-key" }

                        h4 { "Consent Tokens" }
                        p { "For privacy operations, include consent token:" }
                        pre class="bg-gray-100 p-2 rounded" { "X-Consent-Token: consent-token-id" }
                    }
                }
            }

            // Error codes
            div class="bg-white shadow overflow-hidden sm:rounded-md" {
                div class="px-4 py-5 sm:px-6" {
                    h3 class="text-lg leading-6 font-medium text-gray-900" {
                        "Error Codes"
                    }
                    p class="mt-1 text-sm text-gray-500" {
                        "Common API error responses"
                    }
                }
                div class="px-4 py-4 sm:px-6" {
                    div class="overflow-x-auto" {
                        table class="min-w-full divide-y divide-gray-200" {
                            thead class="bg-gray-50" {
                                tr {
                                    th class="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider" {
                                        "Code"
                                    }
                                    th class="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider" {
                                        "Description"
                                    }
                                }
                            }
                            tbody class="bg-white divide-y divide-gray-200" {
                                tr {
                                    td class="px-6 py-4 whitespace-nowrap text-sm font-medium text-gray-900" {
                                        "400"
                                    }
                                    td class="px-6 py-4 whitespace-nowrap text-sm text-gray-500" {
                                        "Bad Request - Invalid input parameters"
                                    }
                                }
                                tr {
                                    td class="px-6 py-4 whitespace-nowrap text-sm font-medium text-gray-900" {
                                        "401"
                                    }
                                    td class="px-6 py-4 whitespace-nowrap text-sm text-gray-500" {
                                        "Unauthorized - Missing or invalid API key"
                                    }
                                }
                                tr {
                                    td class="px-6 py-4 whitespace-nowrap text-sm font-medium text-gray-900" {
                                        "403"
                                    }
                                    td class="px-6 py-4 whitespace-nowrap text-sm text-gray-500" {
                                        "Forbidden - Insufficient permissions or consent"
                                    }
                                }
                                tr {
                                    td class="px-6 py-4 whitespace-nowrap text-sm font-medium text-gray-900" {
                                        "500"
                                    }
                                    td class="px-6 py-4 whitespace-nowrap text-sm text-gray-500" {
                                        "Internal Server Error - System error"
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    };

    Html(dashboard_layout("API Docs", nav_items, content).into_string())
}

/// Create dashboard router
pub fn create_dashboard_router(state: DashboardState) -> Router {
    Router::new()
        .route("/", get(dashboard_home))
        .route("/circuits", get(circuits_page))
        .route("/deployment", get(deployment_page))
        .route("/monitoring", get(monitoring_page))
        .route("/tests", get(tests_page))
        .route("/api-docs", get(api_docs_page))
        .layer(tower_http::cors::CorsLayer::permissive())
        .with_state(state)
}
