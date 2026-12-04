#!/usr/bin/env python3
"""
PyADRecon Dashboard Generator
Generates an interactive HTML dashboard from CSV outputs
"""

import os
import csv
import json
import base64
import urllib.request
import urllib.error
from datetime import datetime, timedelta
from importlib.resources import files
from pathlib import Path


class DashboardGenerator:
    """Generate interactive HTML dashboard from PyADRecon CSV outputs."""
    
    def __init__(self, csv_dir: str, output_file: str = None):
        self.csv_dir = Path(csv_dir)
        self.output_file = output_file or str(self.csv_dir.parent / "dashboard.html")
        self.data = {}
        
    def load_csv_data(self):
        """Load all CSV files into memory."""
        # Check if CSV-Files subdirectory exists
        csv_subdir = self.csv_dir / "CSV-Files"
        if csv_subdir.is_dir():
            csv_source = csv_subdir
        else:
            csv_source = self.csv_dir
            
        csv_files = list(csv_source.glob("*.csv"))
        
        for csv_file in csv_files:
            module_name = csv_file.stem
            try:
                with open(csv_file, 'r', encoding='utf-8') as f:
                    reader = csv.DictReader(f)
                    self.data[module_name] = list(reader)
            except Exception as e:
                print(f"Warning: Could not load {csv_file.name}: {e}")
        
        return len(self.data) > 0
    
    def generate_html(self):
        """Generate the complete HTML dashboard."""

        assets = files('dashboard_assets')

        def asset(name):
            return (assets / name).read_text(encoding='utf-8')
        
        # Embed data as JavaScript
        data_json = json.dumps(self.data, indent=2)
        
        # Get generation timestamp
        generation_timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        
        # Determine xlsx report filename relative to the dashboard output file
        dashboard_dir = Path(self.output_file).parent
        xlsx_candidates = sorted(dashboard_dir.glob("*-Report.xlsx"))
        if xlsx_candidates:
            xlsx_filename = xlsx_candidates[0].name
        else:
            xlsx_filename = "ADRecon-Report.xlsx"
        
        html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>PyADRecon Dashboard</title>
    
    <!-- Tailwind CSS -->
    <script>{asset('tailwind.js')}</script>
    
    <!-- Vue.js 3 -->
    <script>{asset('vue.global.prod.js')}</script>
    
    <!-- Chart.js -->
    <script>{asset('chart.umd.js')}</script>
    
    <!-- Vis.js Network for graph visualization -->
    <script>{asset('vis-network.min.js')}</script>
    <style>{asset('vis-network.min.css')}</style>
    
    <!-- Font Awesome for icons -->
    <style>{asset('font-awesome-inline.css')}</style>

    <script type="text/plain" id="third-party-licenses">{asset('LICENSES.txt')}</script>
    
    <style>
        [v-cloak] {{ display: none; }}
        
        /* Smooth scrolling */
        html {{
            scroll-behavior: smooth;
        }}
        
        /* Dark mode styles */
        body.dark {{
            background-color: #0f172a;
            color: #f1f5f9;
        }}
        
        .dark .bg-white {{
            background-color: #1e293b;
            color: #f1f5f9;
        }}
        
        .dark .bg-gray-50 {{
            background-color: #0f172a;
        }}
        
        .dark .text-gray-900 {{
            color: #f1f5f9;
        }}
        
        .dark .text-gray-600 {{
            color: #cbd5e1;
        }}
        
        .dark .text-gray-500 {{
            color: #94a3b8;
        }}
        
        .dark .border-gray-200 {{
            border-color: #334155;
        }}
        
        .dark .bg-gray-800 {{
            background-color: #1e293b;
        }}
        
        .dark .bg-gray-700 {{
            background-color: #334155;
        }}
        
        .dark .divide-gray-200 {{
            border-color: #334155;
        }}
        
        .badge {{
            display: inline-block;
            padding: 0.25rem 0.75rem;
            border-radius: 0.375rem;
            font-weight: 600;
            font-size: 0.75rem;
            text-transform: uppercase;
        }}
        
        .badge-critical {{
            background-color: #7f1d1d;
            color: white;
        }}
        
        .badge-high {{
            background-color: #dc2626;
            color: white;
        }}
        
        .badge-medium {{
            background-color: #f97316;
            color: white;
        }}
        
        .badge-low {{
            background-color: #fbbf24;
            color: #78350f;
        }}
        
        .badge-info {{
            background-color: #3b82f6;
            color: white;
        }}
        
        .badge-none {{
            background-color: #6b7280;
            color: white;
        }}
        
        .badge-purple {{
            background-color: #9333ea;
            color: white;
        }}
        
        .badge-cyan {{
            background-color: #06b6d4;
            color: white;
        }}
        
        .badge-amber {{
            background-color: #f59e0b;
            color: white;
        }}
        
        .badge-pink {{
            background-color: #ec4899;
            color: white;
        }}
        
        .badge-indigo {{
            background-color: #6366f1;
            color: white;
        }}
        
        .stat-card {{
            transition: transform 0.2s, box-shadow 0.2s;
            cursor: pointer;
        }}
        
        .stat-card:hover {{
            transform: translateY(-2px);
            box-shadow: 0 10px 15px -3px rgba(0, 0, 0, 0.1);
        }}
        
        .table-container {{
            max-height: 600px;
            overflow-y: auto;
        }}
        
        table {{
            border-collapse: collapse;
            width: 100%;
        }}
        
        th {{
            position: sticky;
            top: 0;
            background-color: #f3f4f6;
            z-index: 10;
            cursor: pointer;
            user-select: none;
            padding: 0.75rem 1.5rem;
            font-weight: 600;
        }}
        
        .dark th {{
            background-color: #1e293b;
            color: #f1f5f9;
            border-bottom: 2px solid #334155;
        }}
        
        tbody tr {{
            border-bottom: 1px solid #e5e7eb;
        }}
        
        .dark tbody tr {{
            border-bottom: 1px solid #334155;
        }}
        
        tr:hover {{
            background-color: #f9fafb;
        }}
        
        .dark tr:hover {{
            background-color: #334155;
        }}
        
        td {{
            padding: 0.75rem 1.5rem;
            color: #1f2937;
        }}
        
        .dark td {{
            color: #e2e8f0;
        }}
        
        /* Improve text contrast in dark mode */
        .dark input,
        .dark select {{
            background-color: #1e293b;
            border-color: #475569;
            color: #f1f5f9;
        }}
        
        .dark input::placeholder {{
            color: #64748b;
        }}
        
        /* Card backgrounds */
        .dark .stat-card {{
            background-color: #1e293b;
            border: 1px solid #334155;
        }}
        
        #trustGraph {{
            height: 500px;
            border: 1px solid #e5e7eb;
            border-radius: 0.5rem;
        }}
        
        .dark #trustGraph {{
            border-color: #4a5568;
        }}
        
        .search-input {{
            transition: all 0.3s;
        }}
        
        .search-input:focus {{
            transform: scale(1.02);
        }}
        
        /* Loading indicator */
        .loading-message {{
            position: fixed;
            top: 50%;
            left: 50%;
            transform: translate(-50%, -50%);
            background: white;
            padding: 2rem;
            border-radius: 8px;
            box-shadow: 0 4px 6px rgba(0, 0, 0, 0.1);
            display: none;
        }}
        
        .loading-message.show {{
            display: block;
        }}
        
        /* Inline tool links - inherit color, no underline, subtle hover */
        .tool-link {{
            color: inherit;
            text-decoration: none;
            border-bottom: 1px dotted currentColor;
            transition: opacity 0.2s;
        }}
        
        .tool-link:hover {{
            opacity: 0.7;
        }}
    </style>
</head>
<body class="bg-gray-900 dark">
    <div id="app" v-cloak>
        <!-- Header -->
        <header class="bg-white dark:bg-gray-800 shadow-lg sticky top-0 z-50">
            <div class="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-4">
                <div class="flex flex-col lg:flex-row lg:justify-between lg:items-center gap-4">
                    <div class="flex-1">
                        <h1 class="text-2xl sm:text-3xl font-bold text-white cursor-pointer hover:text-blue-400 transition" 
                            @click="scrollToSecurityFindings" 
                            title="Back to Security Findings">
                            <i class="fas fa-shield-halved text-blue-600"></i>
                            PyADRecon Dashboard
                        </h1>
                        <div class="flex flex-wrap gap-x-4 gap-y-1 text-xs sm:text-sm text-gray-400 mt-2">
                            <span v-if="aboutInfo.version" class="whitespace-nowrap">
                                <i class="fas fa-code-branch"></i> {{{{ aboutInfo.version }}}}
                            </span>
                            <span v-if="aboutInfo.domain" class="whitespace-nowrap">
                                <i class="fas fa-network-wired"></i> Target: {{{{ aboutInfo.domain }}}}
                            </span>
                            <span v-if="aboutInfo.user" class="whitespace-nowrap">
                                <i class="fas fa-user"></i> Executed by: {{{{ aboutInfo.user }}}}
                            </span>
                            <span v-if="aboutInfo.computer" class="whitespace-nowrap">
                                <i class="fas fa-desktop"></i> From: {{{{ aboutInfo.computer }}}}
                            </span>
                            <span class="whitespace-nowrap">
                                <i class="fas fa-clock"></i> Generated: {generation_timestamp}
                            </span>
                        </div>
                    </div>
                    <div class="flex flex-wrap gap-2 sm:gap-3 items-center">
                        <a v-if="aboutInfo.github" :href="'https://' + aboutInfo.github" target="_blank"
                           class="px-3 py-2 sm:px-4 rounded-lg bg-gray-700 text-white hover:bg-gray-600 transition text-sm sm:text-base"
                           title="View on GitHub">
                            <i class="fab fa-github"></i><span class="hidden sm:inline ml-1">GitHub</span>
                        </a>
                        <a href="{xlsx_filename}" download
                           class="px-3 py-2 sm:px-4 rounded-lg bg-green-600 text-white hover:bg-green-700 transition text-sm sm:text-base whitespace-nowrap">
                            <i class="fas fa-file-excel"></i> <span class="hidden sm:inline">Download </span>XLSX
                        </a>
                    </div>
                </div>
            </div>
        </header>

        <!-- Navigation Tabs -->
        <nav class="bg-white dark:bg-gray-800 border-b border-gray-200 dark:border-gray-700 sticky z-40" style="top: var(--header-height, 120px);">
            <div class="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
                <div class="flex space-x-8">
                    <button v-for="tab in tabs" :key="tab.id"
                            @click="handleTabClick(tab.id)"
                            :class="[
                                'py-4 px-1 border-b-2 font-medium text-sm transition',
                                activeTab === tab.id 
                                    ? 'border-blue-500 text-blue-600 dark:text-blue-400' 
                                    : 'border-transparent text-gray-500 hover:text-gray-700 hover:border-gray-300'
                            ]">
                        <i :class="tab.icon"></i> {{{{ tab.label }}}} 
                        <span v-if="tab.id === 'findings' && securityIssuesCount > 0" class="ml-2 px-2 py-1 text-xs rounded-full bg-red-100 text-red-800 dark:bg-red-900 dark:text-red-200">
                            {{{{ securityIssuesCount }}}}
                        </span>
                        <span v-else-if="tab.count" class="ml-2 px-2 py-1 text-xs rounded-full bg-red-100 text-red-800 dark:bg-red-900 dark:text-red-200">
                            {{{{ tab.count }}}}
                        </span>
                    </button>
                </div>
            </div>
        </nav>

        <!-- Main Content -->
        <main class="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-8">
            
            <!-- Overview Tab -->
            <div v-if="activeTab === 'overview'" class="space-y-6">
                <!-- Security Findings Tiles -->
                <div id="security-findings-section" class="mb-6">
                    <h3 class="text-lg font-semibold text-gray-700 dark:text-gray-300 mb-3">
                        <i class="fas fa-shield-virus"></i> Security Findings
                    </h3>
                    <div class="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
                    <div v-if="vulnerableCertTemplates.length > 0" @click="navigateToSection('findings', 'adcs-templates-section')" class="stat-card bg-white dark:bg-gray-800 rounded-lg shadow p-6 cursor-pointer hover:shadow-lg transition-shadow">
                            <div class="flex items-center">
                                <div class="flex-shrink-0 bg-orange-100 dark:bg-orange-900/30 rounded-md p-3">
                                    <i class="fas fa-certificate text-orange-600 text-2xl"></i>
                                </div>
                                <div class="ml-5 w-0 flex-1">
                                    <dl>
                                        <dt class="text-sm font-medium text-gray-500 dark:text-gray-400 truncate">ESC Vulnerable</dt>
                                        <dd class="text-3xl font-semibold text-gray-900 dark:text-white">{{{{ vulnerableCertTemplates.length }}}}</dd>
                                        <dd class="text-xs text-gray-500 dark:text-gray-400 mt-1">
                                            ADCS templates
                                        </dd>
                                    </dl>
                                </div>
                            </div>
                        </div>
                        <div v-if="kerberoastable.length > 0" @click="navigateToSection('findings', 'kerberoastable-section')" class="stat-card bg-white dark:bg-gray-800 rounded-lg shadow p-6 cursor-pointer hover:shadow-lg transition-shadow">
                        <div class="flex items-center">
                            <div class="flex-shrink-0 bg-purple-100 dark:bg-purple-900/30 rounded-md p-3">
                                <i class="fas fa-ticket text-purple-600 text-2xl"></i>
                            </div>
                            <div class="ml-5 w-0 flex-1">
                                <dl>
                                    <dt class="text-sm font-medium text-gray-500 dark:text-gray-400 truncate">Kerberoastable</dt>
                                    <dd class="text-3xl font-semibold text-gray-900 dark:text-white">{{{{ kerberoastable.length }}}}</dd>
                                    <dd class="text-xs text-gray-500 dark:text-gray-400 mt-1">
                                        Users with SPN
                                    </dd>
                                </dl>
                            </div>
                        </div>
                    </div>
                    
                        <div v-if="asreproastable.length > 0" @click="navigateToSection('findings', 'asreproastable-section')" class="stat-card bg-white dark:bg-gray-800 rounded-lg shadow p-6 cursor-pointer hover:shadow-lg transition-shadow">
                        <div class="flex items-center">
                            <div class="flex-shrink-0 bg-pink-100 dark:bg-pink-900/30 rounded-md p-3">
                                <i class="fas fa-key text-pink-600 text-2xl"></i>
                            </div>
                            <div class="ml-5 w-0 flex-1">
                                <dl>
                                    <dt class="text-sm font-medium text-gray-500 dark:text-gray-400 truncate">ASREPRoastable</dt>
                                    <dd class="text-3xl font-semibold text-gray-900 dark:text-white">{{{{ asreproastable.length }}}}</dd>
                                    <dd class="text-xs text-gray-500 dark:text-gray-400 mt-1">
                                        Users without pre-auth
                                    </dd>
                                </dl>
                            </div>
                        </div>
                    </div>
                    
                        <div v-if="usersWithPasswordsInInfo.length > 0" @click="navigateToSection('findings', 'passwords-section')" class="stat-card bg-white dark:bg-gray-800 rounded-lg shadow p-6 cursor-pointer hover:shadow-lg transition-shadow">
                        <div class="flex items-center">
                            <div class="flex-shrink-0 bg-red-100 dark:bg-red-900/30 rounded-md p-3">
                                <i class="fas fa-lock-open text-red-600 text-2xl"></i>
                            </div>
                            <div class="ml-5 w-0 flex-1">
                                <dl>
                                    <dt class="text-sm font-medium text-gray-500 dark:text-gray-400 truncate">Cleartext Passwords</dt>
                                    <dd class="text-3xl font-semibold text-gray-900 dark:text-white">{{{{ usersWithPasswordsInInfo.length }}}}</dd>
                                    <dd class="text-xs text-gray-500 dark:text-gray-400 mt-1">
                                        Found in LDAP attributes
                                    </dd>
                                </dl>
                            </div>
                        </div>
                    </div>
                    
                    <div v-if="lapsReadable.length > 0" @click="navigateToSection('findings', 'laps-section')" class="stat-card bg-white dark:bg-gray-800 rounded-lg shadow p-6 cursor-pointer hover:shadow-lg transition-shadow">
                        <div class="flex items-center">
                            <div class="flex-shrink-0 bg-indigo-100 dark:bg-indigo-900/30 rounded-md p-3">
                                <i class="fas fa-user-shield text-indigo-600 text-2xl"></i>
                            </div>
                            <div class="ml-5 w-0 flex-1">
                                <dl>
                                    <dt class="text-sm font-medium text-gray-500 dark:text-gray-400 truncate">LAPS Readable</dt>
                                    <dd class="text-3xl font-semibold text-gray-900 dark:text-white">{{{{ lapsReadable.length }}}}</dd>
                                    <dd class="text-xs text-gray-500 dark:text-gray-400 mt-1">
                                        Local admin passwords
                                    </dd>
                                </dl>
                            </div>
                        </div>
                    </div>

                    <div v-if="failedCISControls > 0" @click="navigateToSection('findings', 'password-policy-section')" class="stat-card bg-white dark:bg-gray-800 rounded-lg shadow p-6 cursor-pointer hover:shadow-lg transition-shadow">
                        <div class="flex items-center">
                            <div class="flex-shrink-0 bg-yellow-100 dark:bg-yellow-900/30 rounded-md p-3">
                                <i class="fas fa-key text-yellow-600 text-2xl"></i>
                            </div>
                            <div class="ml-5 w-0 flex-1">
                                <dl>
                                    <dt class="text-sm font-medium text-gray-500 dark:text-gray-400 truncate">Password Policy</dt>
                                    <dd class="text-3xl font-semibold text-gray-900 dark:text-white">{{{{ failedCISControls }}}}</dd>
                                    <dd class="text-xs text-gray-500 dark:text-gray-400 mt-1">
                                        Failed CIS controls
                                    </dd>
                                </dl>
                            </div>
                        </div>
                    </div>
                    
                    <div v-if="krbtgtOldPassword.length > 0" @click="navigateToSection('findings', 'krbtgt-section')" class="stat-card bg-white dark:bg-gray-800 rounded-lg shadow p-6 cursor-pointer hover:shadow-lg transition-shadow">
                        <div class="flex items-center">
                            <div class="flex-shrink-0 bg-red-100 dark:bg-red-900/30 rounded-md p-3">
                                <i class="fas fa-crown text-red-600 text-2xl"></i>
                            </div>
                            <div class="ml-5 w-0 flex-1">
                                <dl>
                                    <dt class="text-sm font-medium text-gray-500 dark:text-gray-400 truncate">KRBTGT Password Age</dt>
                                    <dd class="text-3xl font-semibold text-gray-900 dark:text-white">{{{{ krbtgtOldPassword.length }}}}</dd>
                                    <dd class="text-xs text-gray-500 dark:text-gray-400 mt-1">
                                        Golden Ticket risk
                                    </dd>
                                </dl>
                            </div>
                        </div>
                    </div>
                    
                    <div v-if="protectedGroups.length > 0" @click="navigateToSection('findings', 'protected-users-section')" class="stat-card bg-white dark:bg-gray-800 rounded-lg shadow p-6 cursor-pointer hover:shadow-lg transition-shadow">
                        <div class="flex items-center">
                            <div class="flex-shrink-0 bg-teal-100 dark:bg-teal-900/30 rounded-md p-3">
                                <i class="fas fa-shield-alt text-teal-600 text-2xl"></i>
                            </div>
                            <div class="ml-5 w-0 flex-1">
                                <dl>
                                    <dt class="text-sm font-medium text-gray-500 dark:text-gray-400 truncate">Privileged User Accounts</dt>
                                    <dd class="text-3xl font-semibold text-gray-900 dark:text-white">{{{{ unprotectedPrivilegedUsers.length }}}}</dd>
                                    <dd class="text-xs text-gray-500 dark:text-gray-400 mt-1">
                                        Not in Protected Users
                                    </dd>
                                </dl>
                            </div>
                        </div>
                    </div>
                    
                    <div v-if="machineAccountQuota > 0" @click="navigateToSection('findings', 'machine-quota-section')" class="stat-card bg-white dark:bg-gray-800 rounded-lg shadow p-6 cursor-pointer hover:shadow-lg transition-shadow">
                        <div class="flex items-center">
                            <div class="flex-shrink-0 bg-amber-100 dark:bg-amber-900/30 rounded-md p-3">
                                <i class="fas fa-server text-amber-600 text-2xl"></i>
                            </div>
                            <div class="ml-5 w-0 flex-1">
                                <dl>
                                    <dt class="text-sm font-medium text-gray-500 dark:text-gray-400 truncate">Machine Account Quota</dt>
                                    <dd class="text-3xl font-semibold text-gray-900 dark:text-white">{{{{ machineAccountQuota }}}}</dd>
                                    <dd class="text-xs text-gray-500 dark:text-gray-400 mt-1">
                                        Computers can be added
                                    </dd>
                                </dl>
                            </div>
                        </div>
                    </div>
                    
                    <div v-if="unconstrainedDelegationAccounts.length > 0" @click="navigateToSection('findings', 'unconstrained-delegation-section')" class="stat-card bg-white dark:bg-gray-800 rounded-lg shadow p-6 cursor-pointer hover:shadow-lg transition-shadow">
                        <div class="flex items-center">
                            <div class="flex-shrink-0 bg-red-100 dark:bg-red-900/30 rounded-md p-3">
                                <i class="fas fa-user-secret text-red-600 text-2xl"></i>
                            </div>
                            <div class="ml-5 w-0 flex-1">
                                <dl>
                                    <dt class="text-sm font-medium text-gray-500 dark:text-gray-400 truncate">Unconstrained Delegation</dt>
                                    <dd class="text-3xl font-semibold text-gray-900 dark:text-white">{{{{ unconstrainedDelegationAccounts.length }}}}</dd>
                                    <dd class="text-xs text-gray-500 dark:text-gray-400 mt-1">
                                        Impersonation risk
                                    </dd>
                                </dl>
                            </div>
                        </div>
                    </div>
                    
                    <div v-if="constrainedDelegationRisks.length > 0" @click="navigateToSection('findings', 'constrained-delegation-section')" class="stat-card bg-white dark:bg-gray-800 rounded-lg shadow p-6 cursor-pointer hover:shadow-lg transition-shadow">
                        <div class="flex items-center">
                            <div class="flex-shrink-0 bg-orange-100 dark:bg-orange-900/30 rounded-md p-3">
                                <i class="fas fa-exchange-alt text-orange-600 text-2xl"></i>
                            </div>
                            <div class="ml-5 w-0 flex-1">
                                <dl>
                                    <dt class="text-sm font-medium text-gray-500 dark:text-gray-400 truncate">Constrained Delegation</dt>
                                    <dd class="text-3xl font-semibold text-gray-900 dark:text-white">{{{{ constrainedDelegationRisks.length }}}}</dd>
                                    <dd class="text-xs text-gray-500 dark:text-gray-400 mt-1">
                                        Impersonation risk
                                    </dd>
                                </dl>
                            </div>
                        </div>
                    </div>
                    
                    <div v-if="objectsWithSIDHistory.length > 0" @click="navigateToSection('findings', 'sidhistory-section')" class="stat-card bg-white dark:bg-gray-800 rounded-lg shadow p-6 cursor-pointer hover:shadow-lg transition-shadow">
                        <div class="flex items-center">
                            <div class="flex-shrink-0 bg-purple-100 dark:bg-purple-900/30 rounded-md p-3">
                                <i class="fas fa-history text-purple-600 text-2xl"></i>
                            </div>
                            <div class="ml-5 w-0 flex-1">
                                <dl>
                                    <dt class="text-sm font-medium text-gray-500 dark:text-gray-400 truncate">SID History</dt>
                                    <dd class="text-3xl font-semibold text-gray-900 dark:text-white">{{{{ objectsWithSIDHistory.length }}}}</dd>
                                    <dd class="text-xs text-gray-500 dark:text-gray-400 mt-1">
                                        Privilege escalation risk
                                    </dd>
                                </dl>
                            </div>
                        </div>
                    </div>
                    
                    <div v-if="foreignSecurityPrincipals.length > 0" @click="navigateToSection('findings', 'foreign-principals-section')" class="stat-card bg-white dark:bg-gray-800 rounded-lg shadow p-6 cursor-pointer hover:shadow-lg transition-shadow">
                        <div class="flex items-center">
                            <div class="flex-shrink-0 bg-pink-100 dark:bg-pink-900/30 rounded-md p-3">
                                <i class="fas fa-globe text-pink-600 text-2xl"></i>
                            </div>
                            <div class="ml-5 w-0 flex-1">
                                <dl>
                                    <dt class="text-sm font-medium text-gray-500 dark:text-gray-400 truncate">Foreign Principals</dt>
                                    <dd class="text-3xl font-semibold text-gray-900 dark:text-white">{{{{ foreignSecurityPrincipals.length }}}}</dd>
                                    <dd class="text-xs text-gray-500 dark:text-gray-400 mt-1">
                                        In privileged groups
                                    </dd>
                                </dl>
                            </div>
                        </div>
                    </div>
                    
                    <div v-if="vulnerableGMSA.length > 0" @click="navigateToSection('findings', 'gmsa-vulnerabilities-section')" class="stat-card bg-white dark:bg-gray-800 rounded-lg shadow p-6 cursor-pointer hover:shadow-lg transition-shadow">
                        <div class="flex items-center">
                            <div class="flex-shrink-0 bg-yellow-100 dark:bg-yellow-900/30 rounded-md p-3">
                                <i class="fas fa-user-cog text-yellow-600 text-2xl"></i>
                            </div>
                            <div class="ml-5 w-0 flex-1">
                                <dl>
                                    <dt class="text-sm font-medium text-gray-500 dark:text-gray-400 truncate">gMSA Misconfigurations</dt>
                                    <dd class="text-3xl font-semibold text-gray-900 dark:text-white">{{{{ vulnerableGMSA.length }}}}</dd>
                                    <dd class="text-xs text-gray-500 dark:text-gray-400 mt-1">
                                        Permission issues
                                    </dd>
                                </dl>
                            </div>
                        </div>
                    </div>

                    <div v-if="legacyOperatingSystems.length > 0" @click="navigateToSection('findings', 'legacy-os-section')" class="stat-card bg-white dark:bg-gray-800 rounded-lg shadow p-6 cursor-pointer hover:shadow-lg transition-shadow">
                        <div class="flex items-center">
                            <div class="flex-shrink-0 bg-red-100 dark:bg-red-900/30 rounded-md p-3">
                                <i class="fas fa-desktop text-red-600 text-2xl"></i>
                            </div>
                            <div class="ml-5 w-0 flex-1">
                                <dl>
                                    <dt class="text-sm font-medium text-gray-500 dark:text-gray-400 truncate">Legacy OS Systems</dt>
                                    <dd class="text-3xl font-semibold text-gray-900 dark:text-white">{{{{ legacyOperatingSystems.length }}}}</dd>
                                    <dd class="text-xs text-gray-500 dark:text-gray-400 mt-1">
                                        Unpatched or End-of-Life (EOL)
                                    </dd>
                                </dl>
                            </div>
                        </div>
                    </div>

                    <div v-if="pre2kComputers.length > 0" @click="navigateToSection('findings', 'pre2k-section')" class="stat-card bg-white dark:bg-gray-800 rounded-lg shadow p-6 cursor-pointer hover:shadow-lg transition-shadow">
                        <div class="flex items-center">
                            <div class="flex-shrink-0 bg-red-100 dark:bg-red-900/30 rounded-md p-3">
                                <i class="fas fa-laptop text-red-600 text-2xl"></i>
                            </div>
                            <div class="ml-5 w-0 flex-1">
                                <dl>
                                    <dt class="text-sm font-medium text-gray-500 dark:text-gray-400 truncate">Pre-Windows 2000 Computers</dt>
                                    <dd class="text-3xl font-semibold text-gray-900 dark:text-white">{{{{ pre2kComputers.length }}}}</dd>
                                    <dd class="text-xs text-gray-500 dark:text-gray-400 mt-1">
                                        Likely predictable passwords
                                    </dd>
                                </dl>
                            </div>
                        </div>
                    </div>
                </div>
                </div>

                <!-- Domain Information Tiles -->
                <div class="mb-6">
                    <h3 class="text-lg font-semibold text-gray-700 dark:text-gray-300 mb-3">
                        <i class="fas fa-info-circle"></i> Domain Information
                    </h3>
                    <div class="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-6">

                    <div class="stat-card bg-white dark:bg-gray-800 rounded-lg shadow p-6">
                        <div class="flex items-center">
                            <div class="flex-shrink-0 bg-cyan-100 dark:bg-cyan-900/30 rounded-md p-3">
                                <i class="fas fa-server text-cyan-600 text-2xl"></i>
                            </div>
                            <div class="ml-5 w-0 flex-1">
                                <dl>
                                    <dt class="text-sm font-medium text-gray-500 dark:text-gray-400 truncate">Domain Controllers</dt>
                                    <dd class="text-3xl font-semibold text-gray-900 dark:text-white">{{{{ domainControllers.length }}}}</dd>
                                    <dd class="text-xs text-gray-500 dark:text-gray-400 mt-1">More details in XLSX</dd>
                                </dl>
                            </div>
                        </div>
                    </div>

                        <div @click="activeTab = 'users'; userFilter = 'all'; activeView = 'all';" class="stat-card bg-white dark:bg-gray-800 rounded-lg shadow p-6 cursor-pointer hover:shadow-lg transition-shadow">
                        <div class="flex items-center">
                            <div class="flex-shrink-0 bg-blue-100 dark:bg-blue-900/30 rounded-md p-3">
                                <i class="fas fa-users text-blue-600 text-2xl"></i>
                            </div>
                            <div class="ml-5 w-0 flex-1">
                                <dl>
                                    <dt class="text-sm font-medium text-gray-500 dark:text-gray-400 truncate">
                                        Total Users
                                    </dt>
                                    <dd class="text-3xl font-semibold text-gray-900 dark:text-white">
                                        {{{{ users.length }}}}
                                    </dd>
                                    <dd class="text-sm text-gray-500 dark:text-gray-400">
                                        {{{{ enabledUsers.length }}}} enabled
                                    </dd>
                                </dl>
                            </div>
                        </div>
                    </div>

                        <div @click="activeTab = 'users'; userFilter = 'privileged';" class="stat-card bg-white dark:bg-gray-800 rounded-lg shadow p-6 cursor-pointer hover:shadow-lg transition-shadow">
                        <div class="flex items-center">
                            <div class="flex-shrink-0 bg-yellow-100 dark:bg-yellow-900/30 rounded-md p-3">
                                <i class="fas fa-user-shield text-yellow-600 text-2xl"></i>
                            </div>
                            <div class="ml-5 w-0 flex-1">
                                <dl>
                                    <dt class="text-sm font-medium text-gray-500 dark:text-gray-400 truncate">
                                        Privileged Users
                                    </dt>
                                    <dd class="text-3xl font-semibold text-gray-900 dark:text-white">
                                        {{{{ privilegedUsers.length }}}}
                                    </dd>
                                    <dd class="text-xs text-gray-500 dark:text-gray-400 mt-1">
                                        AdminCount=1
                                    </dd>
                                </dl>
                            </div>
                        </div>
                    </div>

                    <div @click="activeTab = 'users'; userFilter = 'dormant';" class="stat-card bg-white dark:bg-gray-800 rounded-lg shadow p-6 cursor-pointer hover:shadow-lg transition-shadow">
                        <div class="flex items-center">
                            <div class="flex-shrink-0 bg-gray-100 dark:bg-gray-700 rounded-md p-3">
                                <i class="fas fa-user-clock text-gray-600 text-2xl"></i>
                            </div>
                            <div class="ml-5 w-0 flex-1">
                                <dl>
                                    <dt class="text-sm font-medium text-gray-500 dark:text-gray-400 truncate">Dormant Users</dt>
                                    <dd class="text-3xl font-semibold text-gray-900 dark:text-white">{{{{ dormantUsers.length }}}}</dd>
                                    <dd class="text-xs text-gray-500 dark:text-gray-400">90+ days inactive</dd>
                                </dl>
                            </div>
                        </div>
                    </div>

                    <div class="stat-card bg-white dark:bg-gray-800 rounded-lg shadow p-6">
                        <div class="flex items-center">
                            <div class="flex-shrink-0 bg-teal-100 dark:bg-teal-900/30 rounded-md p-3">
                                <i class="fas fa-cog text-teal-600 text-2xl"></i>
                            </div>
                            <div class="ml-5 w-0 flex-1">
                                <dl>
                                    <dt class="text-sm font-medium text-gray-500 dark:text-gray-400 truncate">gMSA</dt>
                                    <dd class="text-3xl font-semibold text-gray-900 dark:text-white">{{{{ gmsa.length }}}}</dd>
                                    <dd class="text-xs text-gray-500 dark:text-gray-400 mt-1">More details in XLSX</dd>
                                </dl>
                            </div>
                        </div>
                    </div>

                        <div @click="activeTab = 'computers'; activeView = 'all';" class="stat-card bg-white dark:bg-gray-800 rounded-lg shadow p-6 cursor-pointer hover:shadow-lg transition-shadow">
                        <div class="flex items-center">
                            <div class="flex-shrink-0 bg-green-100 dark:bg-green-900/30 rounded-md p-3">
                                <i class="fas fa-desktop text-green-600 text-2xl"></i>
                            </div>
                            <div class="ml-5 w-0 flex-1">
                                <dl>
                                    <dt class="text-sm font-medium text-gray-500 dark:text-gray-400 truncate">
                                        Computers
                                    </dt>
                                    <dd class="text-3xl font-semibold text-gray-900 dark:text-white">
                                        {{{{ computers.length }}}}
                                    </dd>
                                    <dd class="text-sm text-gray-500 dark:text-gray-400">
                                        {{{{ enabledComputers.length }}}} enabled
                                    </dd>
                                </dl>
                            </div>
                        </div>
                    </div>

                    <div class="stat-card bg-white dark:bg-gray-800 rounded-lg shadow p-6">
                        <div class="flex items-center">
                            <div class="flex-shrink-0 bg-amber-100 dark:bg-amber-900/30 rounded-md p-3">
                                <i class="fas fa-print text-amber-600 text-2xl"></i>
                            </div>
                            <div class="ml-5 w-0 flex-1">
                                <dl>
                                    <dt class="text-sm font-medium text-gray-500 dark:text-gray-400 truncate">Printers</dt>
                                    <dd class="text-3xl font-semibold text-gray-900 dark:text-white">{{{{ printers.length }}}}</dd>
                                    <dd class="text-xs text-gray-500 dark:text-gray-400 mt-1">More details in XLSX</dd>
                                </dl>
                            </div>
                        </div>
                    </div>

                    <div class="stat-card bg-white dark:bg-gray-800 rounded-lg shadow p-6">
                        <div class="flex items-center">
                            <div class="flex-shrink-0 bg-purple-100 dark:bg-purple-900/30 rounded-md p-3">
                                <i class="fas fa-users-cog text-purple-600 text-2xl"></i>
                            </div>
                            <div class="ml-5 w-0 flex-1">
                                <dl>
                                    <dt class="text-sm font-medium text-gray-500 dark:text-gray-400 truncate">Groups</dt>
                                    <dd class="text-3xl font-semibold text-gray-900 dark:text-white">{{{{ groups.length }}}}</dd>
                                    <dd class="text-xs text-gray-500 dark:text-gray-400 mt-1">More details in XLSX</dd>
                                </dl>
                            </div>
                        </div>
                    </div>

                    <div class="stat-card bg-white dark:bg-gray-800 rounded-lg shadow p-6">
                        <div class="flex items-center">
                            <div class="flex-shrink-0 bg-rose-100 dark:bg-rose-900/30 rounded-md p-3">
                                <i class="fas fa-list-check text-rose-600 text-2xl"></i>
                            </div>
                            <div class="ml-5 w-0 flex-1">
                                <dl>
                                    <dt class="text-sm font-medium text-gray-500 dark:text-gray-400 truncate">GPOs</dt>
                                    <dd class="text-3xl font-semibold text-gray-900 dark:text-white">{{{{ gpos.length }}}}</dd>
                                    <dd class="text-xs text-gray-500 dark:text-gray-400 mt-1">More details in XLSX</dd>
                                </dl>
                            </div>
                        </div>
                    </div>

                    <div class="stat-card bg-white dark:bg-gray-800 rounded-lg shadow p-6">
                        <div class="flex items-center">
                            <div class="flex-shrink-0 bg-emerald-100 dark:bg-emerald-900/30 rounded-md p-3">
                                <i class="fas fa-certificate text-emerald-600 text-2xl"></i>
                            </div>
                            <div class="ml-5 w-0 flex-1">
                                <dl>
                                    <dt class="text-sm font-medium text-gray-500 dark:text-gray-400 truncate">Certificate Authorities</dt>
                                    <dd class="text-3xl font-semibold text-gray-900 dark:text-white">{{{{ certificateAuthorities.length }}}}</dd>
                                    <dd class="text-xs text-gray-500 dark:text-gray-400 mt-1">More details in XLSX</dd>
                                </dl>
                            </div>
                        </div>
                    </div>

                    <div class="stat-card bg-white dark:bg-gray-800 rounded-lg shadow p-6">
                        <div class="flex items-center">
                            <div class="flex-shrink-0 bg-lime-100 dark:bg-lime-900/30 rounded-md p-3">
                                <i class="fas fa-sitemap text-lime-600 text-2xl"></i>
                            </div>
                            <div class="ml-5 w-0 flex-1">
                                <dl>
                                    <dt class="text-sm font-medium text-gray-500 dark:text-gray-400 truncate">Trusts</dt>
                                    <dd class="text-3xl font-semibold text-gray-900 dark:text-white">{{{{ trusts.length }}}}</dd>
                                    <dd class="text-xs text-gray-500 dark:text-gray-400 mt-1">More details in XLSX</dd>
                                </dl>
                            </div>
                        </div>
                    </div>

                    <div class="stat-card bg-white dark:bg-gray-800 rounded-lg shadow p-6">
                        <div class="flex items-center">
                            <div class="flex-shrink-0 bg-indigo-100 dark:bg-indigo-900/30 rounded-md p-3">
                                <i class="fas fa-folder-tree text-indigo-600 text-2xl"></i>
                            </div>
                            <div class="ml-5 w-0 flex-1">
                                <dl>
                                    <dt class="text-sm font-medium text-gray-500 dark:text-gray-400 truncate">OUs</dt>
                                    <dd class="text-3xl font-semibold text-gray-900 dark:text-white">{{{{ ous.length }}}}</dd>
                                    <dd class="text-xs text-gray-500 dark:text-gray-400 mt-1">More details in XLSX</dd>
                                </dl>
                            </div>
                        </div>
                    </div>

                    <div class="stat-card bg-white dark:bg-gray-800 rounded-lg shadow p-6">
                        <div class="flex items-center">
                            <div class="flex-shrink-0 bg-sky-100 dark:bg-sky-900/30 rounded-md p-3">
                                <i class="fas fa-map-marked-alt text-sky-600 text-2xl"></i>
                            </div>
                            <div class="ml-5 w-0 flex-1">
                                <dl>
                                    <dt class="text-sm font-medium text-gray-500 dark:text-gray-400 truncate">Sites</dt>
                                    <dd class="text-3xl font-semibold text-gray-900 dark:text-white">{{{{ sites.length }}}}</dd>
                                    <dd class="text-xs text-gray-500 dark:text-gray-400 mt-1">More details in XLSX</dd>
                                </dl>
                            </div>
                        </div>
                    </div>

                    <div class="stat-card bg-white dark:bg-gray-800 rounded-lg shadow p-6">
                        <div class="flex items-center">
                            <div class="flex-shrink-0 bg-violet-100 dark:bg-violet-900/30 rounded-md p-3">
                                <i class="fas fa-network-wired text-violet-600 text-2xl"></i>
                            </div>
                            <div class="ml-5 w-0 flex-1">
                                <dl>
                                    <dt class="text-sm font-medium text-gray-500 dark:text-gray-400 truncate">Subnets</dt>
                                    <dd class="text-3xl font-semibold text-gray-900 dark:text-white">{{{{ subnets.length }}}}</dd>
                                    <dd class="text-xs text-gray-500 dark:text-gray-400 mt-1">More details in XLSX</dd>
                                </dl>
                            </div>
                        </div>
                    </div>

                    <div class="stat-card bg-white dark:bg-gray-800 rounded-lg shadow p-6">
                        <div class="flex items-center">
                            <div class="flex-shrink-0 bg-fuchsia-100 dark:bg-fuchsia-900/30 rounded-md p-3">
                                <i class="fas fa-shield-halved text-fuchsia-600 text-2xl"></i>
                            </div>
                            <div class="ml-5 w-0 flex-1">
                                <dl>
                                    <dt class="text-sm font-medium text-gray-500 dark:text-gray-400 truncate">Fine-Grained Pwd Policies</dt>
                                    <dd class="text-3xl font-semibold text-gray-900 dark:text-white">{{{{ fineGrainedPasswordPolicy.length }}}}</dd>
                                    <dd class="text-xs text-gray-500 dark:text-gray-400 mt-1">More details in XLSX</dd>
                                </dl>
                            </div>
                        </div>
                    </div>
                </div>
                </div>

                <!-- User Account Status Chart -->
                <div class="bg-white dark:bg-gray-800 rounded-lg shadow p-6">
                    <h3 class="text-lg font-semibold text-gray-900 dark:text-white mb-4">
                        <i class="fas fa-chart-bar"></i> User Account Status Overview
                    </h3>
                    <canvas id="userStatusChart"></canvas>
                </div>

                <!-- Domain Trust Graph -->
                <div v-if="trusts.length > 0" class="bg-white dark:bg-gray-800 rounded-lg shadow p-6">
                    <h3 class="text-lg font-semibold text-gray-900 dark:text-white mb-4">
                        <i class="fas fa-sitemap"></i> Domain Trust Relationships
                    </h3>
                    <div id="trustGraph"></div>
                    <div class="mt-4 flex items-center flex-wrap gap-4 text-sm text-gray-600 dark:text-gray-400">
                        <div class="flex items-center">
                            <div class="w-4 h-4 bg-blue-500 rounded mr-2"></div>
                            <span>Source Domain</span>
                        </div>
                        <div class="flex items-center">
                            <div class="w-4 h-4 bg-green-500 rounded mr-2"></div>
                            <span>Trusted Domain</span>
                        </div>
                        <div class="flex items-center">
                            <div class="w-4 h-4 bg-purple-500 rounded-full mr-2"></div>
                            <span>User Counts</span>
                        </div>
                        <div class="flex items-center">
                            <div class="w-4 h-4 bg-amber-500 rounded-full mr-2"></div>
                            <span>Computer Counts</span>
                        </div>
                    </div>
                </div>
            </div>

            <!-- Findings Tab -->
            <div v-if="activeTab === 'findings'" class="space-y-6">
                <!-- ESC Vulnerable ADCS Templates -->
                <div id="adcs-templates-section" v-if="vulnerableCertTemplates.length > 0" class="bg-white dark:bg-gray-800 rounded-lg shadow p-6">
                    <h2 class="text-2xl font-bold text-gray-900 dark:text-white mb-4">
                        <i class="fas fa-certificate text-orange-600"></i> ESC Vulnerable ADCS Templates ({{{{ vulnerableCertTemplates.length }}}})
                    </h2>
                    <div class="bg-orange-50 dark:bg-orange-900/20 border-l-4 border-orange-500 p-4 mb-6">
                        <h3 class="font-semibold text-orange-800 dark:text-orange-200 mb-2">🎯 Issue & Impact</h3>
                        <p class="text-orange-700 dark:text-orange-300 text-sm mb-3">
                            Active Directory Certificate Services (ADCS) templates vulnerable to privilege escalation techniques cataloged as ESC (Escalation Scenarios). Misconfigured templates allow unauthorized certificate enrollment, leading to authentication as privileged users.
                        </p>
                        <h3 class="font-semibold text-orange-800 dark:text-orange-200 mb-2">⚔️ Attacker Benefit</h3>
                        <p class="text-orange-700 dark:text-orange-300 text-sm mb-3">
                            Attackers can request rogue certificates for domain administrators or other high-privilege accounts, achieving persistent domain compromise without account credentials.
                        </p>
                        <h3 class="font-semibold text-orange-800 dark:text-orange-200 mb-2">🔓 Exploitation Method</h3>
                        <p class="text-orange-700 dark:text-orange-300 text-sm mb-3">
                            Tools like <a href="https://github.com/ly4k/Certipy" target="_blank" class="tool-link">Certipy</a> or <a href="https://github.com/GhostPack/Certify" target="_blank" class="tool-link">Certify</a> identify vulnerable templates. Attackers request certificates with elevated permissions, then authenticate using the certificate to obtain TGTs or NTLM hashes.
                        </p>
                        <h3 class="font-semibold text-orange-800 dark:text-orange-200 mb-2">💡 Remediation</h3>
                        <p class="text-orange-700 dark:text-orange-300 text-sm">
                            <strong>Secure template permissions:</strong> Remove enrollment rights from Domain Users/Authenticated Users. Enable Manager Approval for high-risk templates. Set "This number of authorized signatures" to ≥1. Disable "Enrollee Supplies Subject" or require manager approval. For ESC9 configure certificate mapping to Strong (preventing certificate theft impersonation) or remove the CT_FLAG_NO_SECURITY_EXTENSION flag from enrollment flags. Regularly audit certificate templates against ESC vulnerabilities using <a href="https://github.com/GhostPack/Certify" target="_blank" class="tool-link">Certify</a>, <a href="https://github.com/ly4k/Certipy" target="_blank" class="tool-link">Certipy</a> or <a href="https://github.com/TrimarcJake/Locksmith" target="_blank" class="tool-link">Locksmith</a>.
                        </p>
                    </div>
                    <div class="table-container">
                        <table class="min-w-full divide-y divide-gray-200 dark:divide-gray-700">
                            <thead>
                                <tr>
                                    <th @click="sortVulnCertTemplates('Template Name')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700">
                                        Template Name
                                        <i v-if="vulnCertTemplateSortColumn === 'Template Name'" :class="vulnCertTemplateSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                        <i v-else class="fas fa-sort ml-1 opacity-30"></i>
                                    </th>
                                    <th @click="sortVulnCertTemplates('Enabled')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700">
                                        Enabled
                                        <i v-if="vulnCertTemplateSortColumn === 'Enabled'" :class="vulnCertTemplateSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                        <i v-else class="fas fa-sort ml-1 opacity-30"></i>
                                    </th>
                                    <th @click="sortVulnCertTemplates('ESC Vulnerabilities')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700">
                                        ESC Vulnerabilities
                                        <i v-if="vulnCertTemplateSortColumn === 'ESC Vulnerabilities'" :class="vulnCertTemplateSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                        <i v-else class="fas fa-sort ml-1 opacity-30"></i>
                                    </th>
                                    <th @click="sortVulnCertTemplates('Risk Factors')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700">
                                        Risk Factors
                                        <i v-if="vulnCertTemplateSortColumn === 'Risk Factors'" :class="vulnCertTemplateSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                        <i v-else class="fas fa-sort ml-1 opacity-30"></i>
                                    </th>
                                    <th @click="sortVulnCertTemplates('Enrollment Rights')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700">
                                        Enrollment Rights
                                        <i v-if="vulnCertTemplateSortColumn === 'Enrollment Rights'" :class="vulnCertTemplateSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                        <i v-else class="fas fa-sort ml-1 opacity-30"></i>
                                    </th>
                                    <th @click="sortVulnCertTemplates('Requires Manager Approval')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700">
                                        Manager Approval
                                        <i v-if="vulnCertTemplateSortColumn === 'Requires Manager Approval'" :class="vulnCertTemplateSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                        <i v-else class="fas fa-sort ml-1 opacity-30"></i>
                                    </th>
                                    <th @click="sortVulnCertTemplates('Risk Level')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700">
                                        Risk Level
                                        <i v-if="vulnCertTemplateSortColumn === 'Risk Level'" :class="vulnCertTemplateSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                        <i v-else class="fas fa-sort ml-1 opacity-30"></i>
                                    </th>
                                </tr>
                            </thead>
                            <tbody class="divide-y divide-gray-200 dark:divide-gray-700">
                                <tr v-for="template in paginatedVulnCertTemplates" :key="template['Template Name']">
                                    <td class="px-6 py-4 whitespace-nowrap font-medium">{{{{ template['Template Name'] }}}}</td>
                                    <td class="px-6 py-4">
                                        <span v-if="template['Enabled'] === true || template['Enabled'] === 'True'" class="badge badge-info">Yes</span>
                                        <span v-else-if="template['Enabled'] === false || template['Enabled'] === 'False'" class="badge badge-none">No</span>
                                        <span v-else class="badge badge-medium">Unknown</span>
                                    </td>
                                    <td class="px-6 py-4">
                                        <span v-if="template['ESC Vulnerabilities'] !== 'None'" class="text-red-600 dark:text-red-400 font-semibold">
                                            {{{{ template['ESC Vulnerabilities'] }}}}
                                        </span>
                                        <span v-else class="text-gray-500">None</span>
                                    </td>
                                    <td class="px-6 py-4 text-sm">{{{{ template['Risk Factors'] !== 'None' ? template['Risk Factors'] : '-' }}}}</td>
                                    <td class="px-6 py-4 text-sm">{{{{ template['Enrollment Rights'] }}}}</td>
                                    <td class="px-6 py-4">
                                        <span v-if="template['Requires Manager Approval'] === true || template['Requires Manager Approval'] === 'True'" class="badge badge-low">Yes</span>
                                        <span v-else class="badge badge-high">No</span>
                                    </td>
                                    <td class="px-6 py-4">
                                        <span v-if="template['Risk Level'] === 'CRITICAL'" class="badge badge-critical">CRITICAL</span>
                                        <span v-else-if="template['Risk Level'] === 'HIGH'" class="badge badge-high">HIGH</span>
                                        <span v-else-if="template['Risk Level'] && (template['Risk Level'] === 'MEDIUM' || template['Risk Level'] === 'Medium')" class="badge badge-medium">MEDIUM</span>
                                        <span v-else-if="template['Risk Level'] && (template['Risk Level'] === 'LOW' || template['Risk Level'] === 'Low')" class="badge badge-low">LOW</span>
                                        <span v-else class="badge badge-none">None</span>
                                    </td>
                                </tr>
                            </tbody>
                        </table>
                    </div>
                    
                    <!-- Pagination for Vulnerable Certificate Templates -->
                    <div v-if="Math.ceil(vulnerableCertTemplates.length / itemsPerPage) > 1" class="flex items-center justify-between bg-gray-50 dark:bg-gray-700 px-4 py-3 mt-4 rounded-lg">
                        <div class="flex-1 flex justify-between sm:hidden">
                            <button @click="vulnCertTemplatePage = Math.max(1, vulnCertTemplatePage - 1)" :disabled="vulnCertTemplatePage === 1" class="pagination-btn">Previous</button>
                            <span class="text-sm text-gray-700 dark:text-gray-300">Page {{{{ vulnCertTemplatePage }}}} of {{{{ Math.ceil(vulnerableCertTemplates.length / itemsPerPage) }}}}</span>
                            <button @click="vulnCertTemplatePage = Math.min(Math.ceil(vulnerableCertTemplates.length / itemsPerPage), vulnCertTemplatePage + 1)" :disabled="vulnCertTemplatePage === Math.ceil(vulnerableCertTemplates.length / itemsPerPage)" class="pagination-btn">Next</button>
                        </div>
                        <div class="hidden sm:flex-1 sm:flex sm:items-center sm:justify-between">
                            <div>
                                <p class="text-sm text-gray-700 dark:text-gray-300">
                                    Showing <span class="font-medium">{{{{ (vulnCertTemplatePage - 1) * itemsPerPage + 1 }}}}</span> to <span class="font-medium">{{{{ Math.min(vulnCertTemplatePage * itemsPerPage, vulnerableCertTemplates.length) }}}}</span> of <span class="font-medium">{{{{ vulnerableCertTemplates.length }}}}</span> vulnerable templates
                                </p>
                            </div>
                            <div class="flex gap-2">
                                <button @click="vulnCertTemplatePage = Math.max(1, vulnCertTemplatePage - 1)" :disabled="vulnCertTemplatePage === 1" class="pagination-btn">
                                    <i class="fas fa-chevron-left"></i> Previous
                                </button>
                                <span class="px-3 py-2 text-sm text-gray-700 dark:text-gray-300">
                                    Page {{{{ vulnCertTemplatePage }}}} of {{{{ Math.ceil(vulnerableCertTemplates.length / itemsPerPage) }}}}
                                </span>
                                <button @click="vulnCertTemplatePage = Math.min(Math.ceil(vulnerableCertTemplates.length / itemsPerPage), vulnCertTemplatePage + 1)" :disabled="vulnCertTemplatePage === Math.ceil(vulnerableCertTemplates.length / itemsPerPage)" class="pagination-btn">
                                    Next <i class="fas fa-chevron-right"></i>
                                </button>
                            </div>
                        </div>
                    </div>
                </div>

                <!-- Kerberoastable Accounts -->
                <div id="kerberoastable-section" v-if="kerberoastable.length > 0" class="bg-white dark:bg-gray-800 rounded-lg shadow p-6">
                    <h2 class="text-2xl font-bold text-gray-900 dark:text-white mb-4">
                        <i class="fas fa-ticket text-purple-600"></i> Kerberoastable Accounts ({{{{ kerberoastable.length }}}})
                    </h2>
                    <div class="bg-purple-50 dark:bg-purple-900/20 border-l-4 border-purple-500 p-4 mb-6">
                        <h3 class="font-semibold text-purple-800 dark:text-purple-200 mb-2">🎯 Issue & Impact</h3>
                        <p class="text-purple-700 dark:text-purple-300 text-sm mb-3">
                            Service accounts with registered SPNs (Service Principal Names) are vulnerable to Kerberoasting. The TGS (Ticket Granting Service) ticket contains the service account's password hash encrypted with that account's password.
                        </p>
                        <h3 class="font-semibold text-purple-800 dark:text-purple-200 mb-2">⚔️ Attacker Benefit</h3>
                        <p class="text-purple-700 dark:text-purple-300 text-sm mb-3">
                            Any domain user can request TGS tickets for these accounts and perform offline password cracking without raising alerts. Weak or old passwords are particularly vulnerable.
                        </p>
                        <h3 class="font-semibold text-purple-800 dark:text-purple-200 mb-2">🔓 Exploitation Method</h3>
                        <p class="text-purple-700 dark:text-purple-300 text-sm mb-3">
                            Tools: Rubeus, Invoke-Kerberoast, GetUserSPNs.py. Request TGS tickets, extract to disk, crack with Hashcat/John. Success = service account compromise.
                        </p>
                        <h3 class="font-semibold text-purple-800 dark:text-purple-200 mb-2">💡 Remediation</h3>
                        <p class="text-purple-700 dark:text-purple-300 text-sm">
                            <strong>Use strong passwords (25+ characters) or better gMSA:</strong> Service accounts should use Group Managed Service Accounts (gMSA) which auto-rotate passwords. For standard accounts, enforce minimum 25-character passwords, rotate every 90 days, and implement least privilege. Remove unnecessary SPNs from user accounts.
                        </p>
                    </div>
                    <div class="table-container">
                        <table class="min-w-full divide-y divide-gray-200 dark:divide-gray-700">
                            <thead>
                                <tr>
                                    <th @click="sortKerberoast('SAM Account Name')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700">
                                        User
                                        <i v-if="kerberoastSortColumn === 'SAM Account Name'" :class="kerberoastSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                        <i v-else class="fas fa-sort ml-1 opacity-30"></i>
                                    </th>
                                    <th @click="sortKerberoast('Service Principal Names')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700">
                                        SPN
                                        <i v-if="kerberoastSortColumn === 'Service Principal Names'" :class="kerberoastSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                        <i v-else class="fas fa-sort ml-1 opacity-30"></i>
                                    </th>
                                    <th @click="sortKerberoast('Password Age (days)')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700">
                                        Password Age
                                        <i v-if="kerberoastSortColumn === 'Password Age (days)'" :class="kerberoastSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                        <i v-else class="fas fa-sort ml-1 opacity-30"></i>
                                    </th>
                                    <th @click="sortKerberoast('AdminCount')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700">
                                        Admin
                                        <i v-if="kerberoastSortColumn === 'AdminCount'" :class="kerberoastSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                        <i v-else class="fas fa-sort ml-1 opacity-30"></i>
                                    </th>
                                </tr>
                            </thead>
                            <tbody class="divide-y divide-gray-200 dark:divide-gray-700">
                                <tr v-for="user in paginatedKerberoast" :key="user['SAM Account Name']">
                                    <td class="px-6 py-4 whitespace-nowrap font-medium">{{{{ user['SAM Account Name'] }}}}</td>
                                    <td class="px-6 py-4 text-sm">{{{{ user['Service Principal Names'] }}}}</td>
                                    <td class="px-6 py-4">
                                        <span :class="parseInt(user['Password Age (days)']) > 365 ? 'badge badge-high' : parseInt(user['Password Age (days)']) > 180 ? 'badge badge-medium' : 'badge badge-low'">
                                            {{{{ user['Password Age (days)'] }}}} days
                                        </span>
                                    </td>
                                    <td class="px-6 py-4">
                                        <span v-if="user.AdminCount === '1'" class="badge badge-critical">Admin</span>
                                        <span v-else class="badge badge-none">-</span>
                                    </td>
                                </tr>
                            </tbody>
                        </table>
                    </div>
                    <div v-if="kerberoastable.length > itemsPerPage" class="flex justify-between items-center py-4">
                        <div class="text-sm text-gray-500 dark:text-gray-400">
                            Showing {{{{ ((kerberoastPage - 1) * itemsPerPage) + 1 }}}} to {{{{ Math.min(kerberoastPage * itemsPerPage, kerberoastable.length) }}}} of {{{{ kerberoastable.length }}}} accounts
                        </div>
                        <div class="flex gap-2">
                            <button @click="kerberoastPage = Math.max(1, kerberoastPage - 1)" :disabled="kerberoastPage === 1" 
                                    class="px-3 py-1 rounded bg-blue-600 text-white disabled:bg-gray-400">
                                <i class="fas fa-chevron-left"></i> Previous
                            </button>
                            <span class="px-3 py-1">Page {{{{ kerberoastPage }}}} of {{{{ Math.ceil(kerberoastable.length / itemsPerPage) }}}}</span>
                            <button @click="kerberoastPage = Math.min(Math.ceil(kerberoastable.length / itemsPerPage), kerberoastPage + 1)" 
                                    :disabled="kerberoastPage >= Math.ceil(kerberoastable.length / itemsPerPage)"
                                    class="px-3 py-1 rounded bg-blue-600 text-white disabled:bg-gray-400">
                                Next <i class="fas fa-chevron-right"></i>
                            </button>
                        </div>
                    </div>
                </div>

                <!-- ASREPRoastable Accounts -->
                <div id="asreproastable-section" v-if="asreproastable.length > 0" class="bg-white dark:bg-gray-800 rounded-lg shadow p-6">
                    <h2 class="text-2xl font-bold text-gray-900 dark:text-white mb-4">
                        <i class="fas fa-key text-pink-600"></i> ASREPRoastable Accounts ({{{{ asreproastable.length }}}})
                    </h2>
                    <div class="bg-pink-50 dark:bg-pink-900/20 border-l-4 border-pink-500 p-4 mb-6">
                        <h3 class="font-semibold text-pink-800 dark:text-pink-200 mb-2">🎯 Issue & Impact</h3>
                        <p class="text-pink-700 dark:text-pink-300 text-sm mb-3">
                            Accounts with "Do not require Kerberos preauthentication" enabled bypass the authentication step that normally prevents offline attacks. The AS-REP response contains encrypted material based on the user's password.
                        </p>
                        <h3 class="font-semibold text-pink-800 dark:text-pink-200 mb-2">⚔️ Attacker Benefit</h3>
                        <p class="text-pink-700 dark:text-pink-300 text-sm mb-3">
                            No authentication required - attackers can request AS-REP messages for these accounts without valid credentials and perform offline brute-force attacks.
                        </p>
                        <h3 class="font-semibold text-pink-800 dark:text-pink-200 mb-2">🔓 Exploitation Method</h3>
                        <p class="text-pink-700 dark:text-pink-300 text-sm mb-3">
                            Tools: Rubeus, GetNPUsers.py. Request AS-REP for target accounts, extract encrypted portion, crack offline with Hashcat format 18200 or John.
                        </p>
                        <h3 class="font-semibold text-pink-800 dark:text-pink-200 mb-2">💡 Remediation</h3>
                        <p class="text-pink-700 dark:text-pink-300 text-sm">
                            <strong>Enable Kerberos pre-authentication:</strong> Remove "Do not require Kerberos preauthentication" flag from all user accounts unless absolutely necessary for legacy applications. For required exceptions, enforce strong passwords (25+ characters), monitor for AS-REP requests, and consider isolating these accounts to restricted network segments.
                        </p>
                    </div>
                    <div class="table-container">
                        <table class="min-w-full divide-y divide-gray-200 dark:divide-gray-700">
                            <thead>
                                <tr>
                                    <th @click="sortAsrep('SAM Account Name')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700">
                                        User
                                        <i v-if="asrepSortColumn === 'SAM Account Name'" :class="asrepSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                        <i v-else class="fas fa-sort ml-1 opacity-30"></i>
                                    </th>
                                    <th @click="sortAsrep('Description')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700">
                                        Description
                                        <i v-if="asrepSortColumn === 'Description'" :class="asrepSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                        <i v-else class="fas fa-sort ml-1 opacity-30"></i>
                                    </th>
                                    <th @click="sortAsrep('Password Age (days)')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700">
                                        Password Age
                                        <i v-if="asrepSortColumn === 'Password Age (days)'" :class="asrepSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                        <i v-else class="fas fa-sort ml-1 opacity-30"></i>
                                    </th>
                                    <th @click="sortAsrep('AdminCount')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700">
                                        Admin
                                        <i v-if="asrepSortColumn === 'AdminCount'" :class="asrepSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                        <i v-else class="fas fa-sort ml-1 opacity-30"></i>
                                    </th>
                                </tr>
                            </thead>
                            <tbody class="divide-y divide-gray-200 dark:divide-gray-700">
                                <tr v-for="user in paginatedAsrep" :key="user['SAM Account Name']">
                                    <td class="px-6 py-4 whitespace-nowrap font-medium">{{{{ user['SAM Account Name'] }}}}</td>
                                    <td class="px-6 py-4 text-sm">{{{{ user.Description }}}}</td>
                                    <td class="px-6 py-4">
                                        <span :class="parseInt(user['Password Age (days)']) > 365 ? 'badge badge-high' : parseInt(user['Password Age (days)']) > 180 ? 'badge badge-medium' : 'badge badge-low'">
                                            {{{{ user['Password Age (days)'] }}}} days
                                        </span>
                                    </td>
                                    <td class="px-6 py-4">
                                        <span v-if="user.AdminCount === '1'" class="badge badge-critical">Admin</span>
                                        <span v-else class="badge badge-none">-</span>
                                    </td>
                                </tr>
                            </tbody>
                        </table>
                    </div>
                    <div v-if="asreproastable.length > itemsPerPage" class="flex justify-between items-center py-4">
                        <div class="text-sm text-gray-500 dark:text-gray-400">
                            Showing {{{{ ((asrepPage - 1) * itemsPerPage) + 1 }}}} to {{{{ Math.min(asrepPage * itemsPerPage, asreproastable.length) }}}} of {{{{ asreproastable.length }}}} accounts
                        </div>
                        <div class="flex gap-2">
                            <button @click="asrepPage = Math.max(1, asrepPage - 1)" :disabled="asrepPage === 1" 
                                    class="px-3 py-1 rounded bg-blue-600 text-white disabled:bg-gray-400">
                                <i class="fas fa-chevron-left"></i> Previous
                            </button>
                            <span class="px-3 py-1">Page {{{{ asrepPage }}}} of {{{{ Math.ceil(asreproastable.length / itemsPerPage) }}}}</span>
                            <button @click="asrepPage = Math.min(Math.ceil(asreproastable.length / itemsPerPage), asrepPage + 1)" 
                                    :disabled="asrepPage >= Math.ceil(asreproastable.length / itemsPerPage)"
                                    class="px-3 py-1 rounded bg-blue-600 text-white disabled:bg-gray-400">
                                Next <i class="fas fa-chevron-right"></i>
                            </button>
                        </div>
                    </div>
                </div>

                <!-- Cleartext Passwords in User Fields -->
                <div id="passwords-section" v-if="usersWithPasswordsInInfo.length > 0" class="bg-white dark:bg-gray-800 rounded-lg shadow p-6">
                    <h2 class="text-2xl font-bold text-gray-900 dark:text-white mb-4">
                        <i class="fas fa-lock-open text-red-600"></i> Cleartext Passwords in User Fields ({{{{ usersWithPasswordsInInfo.length }}}})
                    </h2>
                    <div class="bg-red-50 dark:bg-red-900/20 border-l-4 border-red-500 p-4 mb-6">
                        <h3 class="font-semibold text-red-800 dark:text-red-200 mb-2">🎯 Issue & Impact</h3>
                        <p class="text-red-700 dark:text-red-300 text-sm mb-3">
                            User accounts with cleartext or easily identifiable passwords stored in Description or Info fields. This represents severe security hygiene failure where credentials are exposed to any authenticated user.
                        </p>
                        <h3 class="font-semibold text-red-800 dark:text-red-200 mb-2">⚔️ Attacker Benefit</h3>
                        <p class="text-red-700 dark:text-red-300 text-sm mb-3">
                            Instant account compromise without cracking. Attackers simply read user attributes to obtain valid credentials, enabling lateral movement and privilege escalation.
                        </p>
                        <h3 class="font-semibold text-red-800 dark:text-red-200 mb-2">🔓 Exploitation Method</h3>
                        <p class="text-red-700 dark:text-red-300 text-sm mb-3">
                            LDAP queries or tools like BloodHound/PowerView enumerate user descriptions containing password patterns. Direct login with discovered credentials.
                        </p>
                        <h3 class="font-semibold text-red-800 dark:text-red-200 mb-2">💡 Remediation</h3>
                        <p class="text-red-700 dark:text-red-300 text-sm">
                            <strong>Immediately remove all passwords from user attributes:</strong> Clear 'description' and 'info' fields of all password-like strings. Never store secrets in LDAP attributes again. Force password resets for affected accounts. Implement security awareness training about proper credential storage. Regularly audit user attributes using scripts to detect and prevent future occurrences.
                        </p>
                    </div>
                    <div class="table-container">
                        <table class="min-w-full divide-y divide-gray-200 dark:divide-gray-700">
                            <thead>
                                <tr>
                                    <th @click="sortCleartext('UserName')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700">
                                        Username
                                        <i v-if="cleartextSortColumn === 'UserName'" :class="cleartextSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                        <i v-else class="fas fa-sort ml-1 opacity-30"></i>
                                    </th>
                                    <th @click="sortCleartext('Name')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700">
                                        Name
                                        <i v-if="cleartextSortColumn === 'Name'" :class="cleartextSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                        <i v-else class="fas fa-sort ml-1 opacity-30"></i>
                                    </th>
                                    <th @click="sortCleartext('Description')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700">
                                        Description
                                        <i v-if="cleartextSortColumn === 'Description'" :class="cleartextSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                        <i v-else class="fas fa-sort ml-1 opacity-30"></i>
                                    </th>
                                    <th @click="sortCleartext('Info')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700">
                                        Info
                                        <i v-if="cleartextSortColumn === 'Info'" :class="cleartextSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                        <i v-else class="fas fa-sort ml-1 opacity-30"></i>
                                    </th>
                                    <th @click="sortCleartext('AdminCount')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700">
                                        Admin
                                        <i v-if="cleartextSortColumn === 'AdminCount'" :class="cleartextSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                        <i v-else class="fas fa-sort ml-1 opacity-30"></i>
                                    </th>
                                </tr>
                            </thead>
                            <tbody class="divide-y divide-gray-200 dark:divide-gray-700">
                                <tr v-for="user in paginatedCleartextPasswords" :key="user.UserName">
                                    <td class="px-6 py-4 whitespace-nowrap font-medium">{{{{ user.UserName }}}}</td>
                                    <td class="px-6 py-4">{{{{ user.Name }}}}</td>
                                    <td class="px-6 py-4 text-sm">
                                        <span v-if="user.Description" class="text-red-600 dark:text-red-400 font-mono break-all">{{{{ user.Description }}}}</span>
                                        <span v-else class="text-gray-400">-</span>
                                    </td>
                                    <td class="px-6 py-4 text-sm">
                                        <span v-if="user.Info" class="text-red-600 dark:text-red-400 font-mono break-all">{{{{ user.Info }}}}</span>
                                        <span v-else class="text-gray-400">-</span>
                                    </td>
                                    <td class="px-6 py-4">
                                        <span v-if="user.AdminCount === '1'" class="badge badge-critical">Admin</span>
                                        <span v-else class="text-gray-500">-</span>
                                    </td>
                                </tr>
                            </tbody>
                        </table>
                    </div>
                    
                    <!-- Pagination for Cleartext Passwords -->
                    <div v-if="Math.ceil(usersWithPasswordsInInfo.length / itemsPerPage) > 1" class="flex items-center justify-between bg-gray-50 dark:bg-gray-700 px-4 py-3 mt-4 rounded-lg">
                        <div class="flex-1 flex justify-between sm:hidden">
                            <button @click="cleartextPage = Math.max(1, cleartextPage - 1)" :disabled="cleartextPage === 1" class="pagination-btn">Previous</button>
                            <span class="text-sm text-gray-700 dark:text-gray-300">Page {{{{ cleartextPage }}}} of {{{{ Math.ceil(usersWithPasswordsInInfo.length / itemsPerPage) }}}}</span>
                            <button @click="cleartextPage = Math.min(Math.ceil(usersWithPasswordsInInfo.length / itemsPerPage), cleartextPage + 1)" :disabled="cleartextPage === Math.ceil(usersWithPasswordsInInfo.length / itemsPerPage)" class="pagination-btn">Next</button>
                        </div>
                        <div class="hidden sm:flex-1 sm:flex sm:items-center sm:justify-between">
                            <div>
                                <p class="text-sm text-gray-700 dark:text-gray-300">
                                    Showing <span class="font-medium">{{{{ (cleartextPage - 1) * itemsPerPage + 1 }}}}</span> to <span class="font-medium">{{{{ Math.min(cleartextPage * itemsPerPage, usersWithPasswordsInInfo.length) }}}}</span> of <span class="font-medium">{{{{ usersWithPasswordsInInfo.length }}}}</span> users with cleartext passwords
                                </p>
                            </div>
                            <div class="flex gap-2">
                                <button @click="cleartextPage = Math.max(1, cleartextPage - 1)" :disabled="cleartextPage === 1" class="pagination-btn">
                                    <i class="fas fa-chevron-left"></i> Previous
                                </button>
                                <span class="px-3 py-2 text-sm text-gray-700 dark:text-gray-300">
                                    Page {{{{ cleartextPage }}}} of {{{{ Math.ceil(usersWithPasswordsInInfo.length / itemsPerPage) }}}}
                                </span>
                                <button @click="cleartextPage = Math.min(Math.ceil(usersWithPasswordsInInfo.length / itemsPerPage), cleartextPage + 1)" :disabled="cleartextPage === Math.ceil(usersWithPasswordsInInfo.length / itemsPerPage)" class="pagination-btn">
                                    Next <i class="fas fa-chevron-right"></i>
                                </button>
                            </div>
                        </div>
                    </div>
                </div>

                <!-- LAPS Readable Passwords -->
                <div id="laps-section" v-if="lapsReadable.length > 0" class="bg-white dark:bg-gray-800 rounded-lg shadow p-6">
                    <h2 class="text-2xl font-bold text-gray-900 dark:text-white mb-4">
                        <i class="fas fa-key text-indigo-600"></i> LAPS Readable Passwords ({{{{ lapsReadable.length }}}})
                    </h2>
                    <div class="bg-indigo-50 dark:bg-indigo-900/20 border-l-4 border-indigo-500 p-4 mb-6">
                        <h3 class="font-semibold text-indigo-800 dark:text-indigo-200 mb-2">🎯 Issue & Impact</h3>
                        <p class="text-indigo-700 dark:text-indigo-300 text-sm mb-3">
                            Local Administrator Password Solution (LAPS) stores randomized local admin passwords in AD. Misconfigured read permissions allow unauthorized users to retrieve these privileged credentials.
                        </p>
                        <h3 class="font-semibold text-indigo-800 dark:text-indigo-200 mb-2">⚔️ Attacker Benefit</h3>
                        <p class="text-indigo-700 dark:text-indigo-300 text-sm mb-3">
                            Compromised systems with readable LAPS passwords grant local administrator access, enabling credential dumping, persistence mechanisms, and lateral movement across the environment.
                        </p>
                        <h3 class="font-semibold text-indigo-800 dark:text-indigo-200 mb-2">🔓 Exploitation Method</h3>
                        <p class="text-indigo-700 dark:text-indigo-300 text-sm mb-3">
                            Query AD attributes ms-Mcs-AdmPwd and ms-Mcs-AdmPwdExpirationTime. Tools: LAPSToolkit, PowerView. Use retrieved passwords for PSExec/WMI/RDP access.
                        </p>
                        <h3 class="font-semibold text-indigo-800 dark:text-indigo-200 mb-2">💡 Remediation</h3>
                        <p class="text-indigo-700 dark:text-indigo-300 text-sm">
                            <strong>Restrict LAPS password read permissions:</strong> Only designated IT admin groups should have read access to ms-Mcs-AdmPwd attribute. Remove "All Extended Rights" and grant only specific LAPS read permissions to authorized security groups. Regularly audit permissions using AccessChk or custom scripts. Consider implementing LAPS password rotation to limit exposure window.
                        </p>
                    </div>
                    <div class="table-container">
                        <table class="min-w-full divide-y divide-gray-200 dark:divide-gray-700">
                            <thead>
                                <tr>
                                    <th @click="sortLaps('Hostname')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700">
                                        Computer
                                        <i v-if="lapsSortColumn === 'Hostname'" :class="lapsSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                        <i v-else class="fas fa-sort ml-1 opacity-30"></i>
                                    </th>
                                    <th @click="sortLaps('Enabled')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700">
                                        LAPS Enabled
                                        <i v-if="lapsSortColumn === 'Enabled'" :class="lapsSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                        <i v-else class="fas fa-sort ml-1 opacity-30"></i>
                                    </th>
                                    <th @click="sortLaps('Readable')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700">
                                        Readable
                                        <i v-if="lapsSortColumn === 'Readable'" :class="lapsSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                        <i v-else class="fas fa-sort ml-1 opacity-30"></i>
                                    </th>
                                    <th @click="sortLaps('Password')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700">
                                        Password
                                        <i v-if="lapsSortColumn === 'Password'" :class="lapsSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                        <i v-else class="fas fa-sort ml-1 opacity-30"></i>
                                    </th>
                                    <th @click="sortLaps('Expiration')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700">
                                        Expiry
                                        <i v-if="lapsSortColumn === 'Expiration'" :class="lapsSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                        <i v-else class="fas fa-sort ml-1 opacity-30"></i>
                                    </th>
                                    <th @click="sortLaps('Readers')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700">
                                        Readers
                                        <i v-if="lapsSortColumn === 'Readers'" :class="lapsSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                        <i v-else class="fas fa-sort ml-1 opacity-30"></i>
                                    </th>
                                </tr>
                            </thead>
                            <tbody class="divide-y divide-gray-200 dark:divide-gray-700">
                                <tr v-for="computer in paginatedLaps" :key="computer.Hostname">
                                    <td class="px-6 py-4 whitespace-nowrap font-medium">{{{{ computer.Hostname || 'N/A' }}}}</td>
                                    <td class="px-6 py-4">
                                        <span v-if="computer.Enabled === 'True'" class="badge badge-low">Yes</span>
                                        <span v-else class="badge badge-none">No</span>
                                    </td>
                                    <td class="px-6 py-4">
                                        <span v-if="computer.Readable === 'True'" class="badge badge-high">Yes</span>
                                        <span v-else class="badge badge-none">No</span>
                                    </td>
                                    <td class="px-6 py-4 font-mono text-sm">
                                        <span v-if="computer.Password" class="text-red-600 dark:text-red-400 font-semibold">{{{{ computer.Password }}}}</span>
                                        <span v-else class="text-gray-400">-</span>
                                    </td>
                                    <td class="px-6 py-4 whitespace-nowrap">{{{{ computer.Expiration || 'N/A' }}}}</td>
                                    <td class="px-6 py-4 text-sm">
                                        <span v-if="computer.Readers" class="text-orange-600 dark:text-orange-400">{{{{ computer.Readers }}}}</span>
                                        <span v-else class="text-gray-400">-</span>
                                    </td>
                                </tr>
                            </tbody>
                        </table>
                    </div>
                    <div v-if="lapsReadable.length > itemsPerPage" class="flex justify-between items-center mt-4">
                        <div class="text-sm text-gray-500 dark:text-gray-400">
                            Showing {{{{ ((lapsPage - 1) * itemsPerPage) + 1 }}}} to {{{{ Math.min(lapsPage * itemsPerPage, lapsReadable.length) }}}} of {{{{ lapsReadable.length }}}} computers
                        </div>
                        <div class="flex gap-2">
                            <button @click="lapsPage = Math.max(1, lapsPage - 1)" :disabled="lapsPage === 1" 
                                    class="px-3 py-1 rounded bg-blue-600 text-white disabled:bg-gray-400">
                                <i class="fas fa-chevron-left"></i> Previous
                            </button>
                            <span class="px-3 py-1">Page {{{{ lapsPage }}}} of {{{{ Math.ceil(lapsReadable.length / itemsPerPage) }}}}</span>
                            <button @click="lapsPage = Math.min(Math.ceil(lapsReadable.length / itemsPerPage), lapsPage + 1)" 
                                    :disabled="lapsPage >= Math.ceil(lapsReadable.length / itemsPerPage)"
                                    class="px-3 py-1 rounded bg-blue-600 text-white disabled:bg-gray-400">
                                Next <i class="fas fa-chevron-right"></i>
                            </button>
                        </div>
                    </div>
                </div>

                <!-- KRBTGT Password Rotation -->
                <div id="krbtgt-section" v-if="krbtgtOldPassword.length > 0" class="bg-white dark:bg-gray-800 rounded-lg shadow p-6">
                    <h2 class="text-2xl font-bold text-gray-900 dark:text-white mb-4">
                        <i class="fas fa-crown text-red-600"></i> KRBTGT Password Rotation ({{{{ krbtgtOldPassword.length }}}})
                    </h2>
                    <div class="bg-red-50 dark:bg-red-900/20 border-l-4 border-red-500 p-4 mb-6">
                        <h3 class="font-semibold text-red-800 dark:text-red-200 mb-2">🎯 Issue & Impact</h3>
                        <p class="text-red-700 dark:text-red-300 text-sm mb-3">
                            The KRBTGT account password has not been rotated in over 365 days. This account is used to encrypt and sign all Kerberos tickets in the domain. A compromised KRBTGT password hash enables Golden Ticket attacks, providing persistent, undetectable domain dominance.
                        </p>
                        <h3 class="font-semibold text-red-800 dark:text-red-200 mb-2">⚔️ Attacker Benefit</h3>
                        <p class="text-red-700 dark:text-red-300 text-sm mb-3">
                            With the KRBTGT hash, attackers can forge Kerberos Ticket Granting Tickets (TGTs) for any user, including Domain Admins. These Golden Tickets remain valid even after password resets, providing persistent backdoor access. Detection is nearly impossible as forged tickets appear legitimate to all domain systems.
                        </p>
                        <h3 class="font-semibold text-red-800 dark:text-red-200 mb-2">🔓 Exploitation Method</h3>
                        <p class="text-red-700 dark:text-red-300 text-sm mb-3">
                            Tools: Mimikatz, Rubeus, Impacket's ticketer.py. Once KRBTGT hash is obtained (via DCSync or DC compromise), attackers craft Golden Tickets with arbitrary privileges. Tickets work across all domain resources without re-authentication. Old KRBTGT passwords that haven't been rotated remain valid indefinitely.
                        </p>
                        <h3 class="font-semibold text-red-800 dark:text-red-200 mb-2">💡 Remediation</h3>
                        <p class="text-red-700 dark:text-red-300 text-sm">
                            <strong>Rotate KRBTGT password twice</strong> with a 10-hour wait between rotations to invalidate all existing tickets. Use Microsoft's official script or KRBTGT Reset Toolkit. Establish a regular rotation schedule every 180 days and rotate immediately twice after any suspected compromise.
                        </p>
                    </div>
                    <div class="table-container">
                        <table class="min-w-full divide-y divide-gray-200 dark:divide-gray-700">
                            <thead>
                                <tr>
                                    <th class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase">Account Name</th>
                                    <th class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase">Password Last Set</th>
                                    <th class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase">Password Age (days)</th>
                                    <th class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase">Risk</th>
                                </tr>
                            </thead>
                            <tbody class="divide-y divide-gray-200 dark:divide-gray-700">
                                <tr v-for="account in krbtgtOldPassword" :key="account['SAM Account Name'] || account.SAMAccountName || account.UserName || account.User">
                                    <td class="px-6 py-4 whitespace-nowrap font-medium">{{{{ account['SAM Account Name'] || account.SAMAccountName || account.UserName || account.User || 'krbtgt' }}}}</td>
                                    <td class="px-6 py-4">{{{{ account['Password Last Set'] || account.PasswordLastSet || 'N/A' }}}}</td>
                                    <td class="px-6 py-4">
                                        <span :class="parseInt(account['Password Age (days)']) > 730 ? 'badge badge-critical' : 'badge badge-high'">
                                            {{{{ account['Password Age (days)'] }}}} days
                                        </span>
                                    </td>
                                    <td class="px-6 py-4">
                                        <span class="badge badge-critical">GOLDEN TICKET RISK</span>
                                    </td>
                                </tr>
                            </tbody>
                        </table>
                    </div>
                </div>

                <!-- Protected Groups & AdminSDHolder -->
                <div id="protected-users-section" v-if="protectedGroups.length > 0" class="bg-white dark:bg-gray-800 rounded-lg shadow p-6">
                    <h2 class="text-2xl font-bold text-gray-900 dark:text-white mb-4">
                        <i class="fas fa-shield-alt text-teal-600"></i> Not in Protected Users Group ({{{{ unprotectedPrivilegedUsers.length }}}})
                    </h2>
                    
                    <div class="bg-teal-50 dark:bg-teal-900/20 border-l-4 border-teal-500 p-4 mb-6">
                        <h3 class="font-semibold text-teal-800 dark:text-teal-200 mb-2">🎯 Issue & Impact</h3>
                        <p class="text-teal-700 dark:text-teal-300 text-sm mb-3">
                            <strong>IMPORTANT:</strong> Being a member of privileged groups like "Domain Admins" (adminCount=1 protected by AdminSDHolder) does NOT automatically provide "Protected Users" group protections. Tier-0 accounts should have BOTH protections. These are two different security mechanisms:
                        </p>
                        <ul class="list-disc list-inside text-teal-700 dark:text-teal-300 text-sm mb-3 ml-4 space-y-2">
                            <li><strong>AdminSDHolder Protection (adminCount=1):</strong> Prevents unauthorized ACL modifications on privileged accounts and groups. Runs hourly to reset permissions. Provides baseline security for privileged objects.</li>
                            <li><strong>Protected Users Group (CN=Protected Users):</strong> Adds critical authentication hardening on top of AdminSDHolder: blocks NTLM authentication (Kerberos-only with AES), prevents credential delegation, disables credential caching in LSASS, limits TGT lifetime to 4 hours.</li>
                        </ul>
                        <h3 class="font-semibold text-teal-800 dark:text-teal-200 mb-2">⚔️ Attacker Benefit</h3>
                        <p class="text-teal-700 dark:text-teal-300 text-sm mb-3">
                            Accounts with AdminSDHolder protection but without Protected Users hardening remain vulnerable to credential theft: Pass-the-Hash (NTLM credential reuse), Pass-the-Ticket (Kerberos ticket theft), unconstrained/constrained delegation abuse, RC4 downgrade attacks, and credential dumping from LSASS memory. While AdminSDHolder prevents ACL tampering, it doesn't stop authentication-level attacks.
                        </p>
                        <h3 class="font-semibold text-teal-800 dark:text-teal-200 mb-2">🔓 Exploitation Method</h3>
                        <p class="text-teal-700 dark:text-teal-300 text-sm mb-3">
                            Tools: Mimikatz (sekurlsa::logonpasswords, sekurlsa::tickets), Rubeus, Impacket (secretsdump.py, getTGT.py). Extract NTLM hashes/Kerberos tickets from LSASS memory or domain controller. Perform lateral movement using Pass-the-Hash, overpass-the-hash, or delegation attacks. RC4 encryption susceptible to offline cracking and downgrade attacks.
                        </p>
                        <h3 class="font-semibold text-teal-800 dark:text-teal-200 mb-2">💡 Remediation</h3>
                        <p class="text-teal-700 dark:text-teal-300 text-sm">
                            <strong>PowerShell:</strong> <code class="bg-teal-100 dark:bg-teal-800 px-2 py-1 rounded">Add-ADGroupMember -Identity "Protected Users" -Members "username"</code><br>
                            For Windows Server 2012 R2+ domains, add all Tier-0 accounts (Domain Admins, Enterprise Admins, Schema Admins) to the "Protected Users" group for defense-in-depth. <strong>Important:</strong> Do NOT add service accounts or the built-in Administrator (RID 500) if you need NTLM/RC4 for emergency DSRM access. Test compatibility before deployment as legacy applications requiring NTLM/RC4/delegation may break.
                        </p>
                    </div>
                    
                    <!-- User Accounts Table -->
                    <h3 class="text-lg font-semibold text-gray-900 dark:text-white mb-3">
                        <i class="fas fa-user-shield text-blue-600"></i> Privileged User Accounts (Priority Review)
                    </h3>
                    <div class="table-container overflow-x-auto">
                        <table class="min-w-full divide-y divide-gray-200 dark:divide-gray-700">
                            <thead class="bg-gray-100 dark:bg-gray-700">
                                <tr>
                                    <th @click="sortProtectedGroups('SAM Account Name')" class="px-4 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-200 dark:hover:bg-gray-600">
                                        SAM Account
                                        <i v-if="protectedGroupsSortColumn === 'SAM Account Name'" :class="protectedGroupsSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                        <i v-else class="fas fa-sort ml-1 opacity-30"></i>
                                    </th>
                                    <th @click="sortProtectedGroups('AdminSDHolder Protected Group Membership')" class="px-4 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-200 dark:hover:bg-gray-600">
                                        Tier-0 Membership
                                        <i v-if="protectedGroupsSortColumn === 'AdminSDHolder Protected Group Membership'" :class="protectedGroupsSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                        <i v-else class="fas fa-sort ml-1 opacity-30"></i>
                                    </th>
                                    <th @click="sortProtectedGroups('Still in Protected Groups')" class="px-4 py-3 text-center text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-200 dark:hover:bg-gray-600">
                                        Still in Protected Group
                                        <i v-if="protectedGroupsSortColumn === 'Still in Protected Groups'" :class="protectedGroupsSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                        <i v-else class="fas fa-sort ml-1 opacity-30"></i>
                                    </th>
                                    <th @click="sortProtectedGroups('In Protected Users Group')" class="px-4 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-200 dark:hover:bg-gray-600">
                                        Protected Users?
                                        <i v-if="protectedGroupsSortColumn === 'In Protected Users Group'" :class="protectedGroupsSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                        <i v-else class="fas fa-sort ml-1 opacity-30"></i>
                                    </th>
                                    <th @click="sortProtectedGroups('Last Logon')" class="px-4 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-200 dark:hover:bg-gray-600">
                                        Last Logon
                                        <i v-if="protectedGroupsSortColumn === 'Last Logon'" :class="protectedGroupsSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                        <i v-else class="fas fa-sort ml-1 opacity-30"></i>
                                    </th>
                                    <th @click="sortProtectedGroups('Risk Level')" class="px-4 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-200 dark:hover:bg-gray-600">
                                        Risk Level
                                        <i v-if="protectedGroupsSortColumn === 'Risk Level'" :class="protectedGroupsSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                        <i v-else class="fas fa-sort ml-1 opacity-30"></i>
                                    </th>
                                    <th @click="sortProtectedGroups('Recommendations')" class="px-4 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-200 dark:hover:bg-gray-600">
                                        Recommendations
                                        <i v-if="protectedGroupsSortColumn === 'Recommendations'" :class="protectedGroupsSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                        <i v-else class="fas fa-sort ml-1 opacity-30"></i>
                                    </th>
                                    <th @click="sortProtectedGroups('Security Analysis')" class="px-4 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-200 dark:hover:bg-gray-600">
                                        Security Analysis
                                        <i v-if="protectedGroupsSortColumn === 'Security Analysis'" :class="protectedGroupsSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                        <i v-else class="fas fa-sort ml-1 opacity-30"></i>
                                    </th>
                                </tr>
                            </thead>
                            <tbody class="divide-y divide-gray-200 dark:divide-gray-700">
                                <tr v-for="user in paginatedProtectedUsers" :key="user['SAM Account Name']" class="hover:bg-gray-50 dark:hover:bg-gray-700">
                                    <td class="px-4 py-4 whitespace-nowrap font-mono text-sm font-medium">{{{{ user['SAM Account Name'] }}}}</td>
                                    <td class="px-4 py-4 text-sm max-w-xs">
                                        <div class="space-y-1">
                                            <template v-for="group in (user['AdminSDHolder Protected Group Membership'] || 'None').split(';')" :key="group">
                                                <span v-if="group.trim() !== 'None'" class="inline-flex items-center px-2 py-1 rounded text-xs font-medium bg-red-100 dark:bg-red-900 text-red-800 dark:text-red-200 mr-1 mb-1">
                                                    {{{{ group.trim() }}}}
                                                </span>
                                                <span v-else class="text-gray-500 dark:text-gray-400 text-xs">None</span>
                                            </template>
                                        </div>
                                    </td>
                                    <td class="px-4 py-4 whitespace-nowrap text-center">
                                        <span v-if="user['Still in Protected Groups'] === 'Yes'" class="inline-flex items-center px-3 py-1 rounded-full text-xs font-bold bg-green-100 dark:bg-green-900 text-green-800 dark:text-green-200">YES</span>
                                        <span v-else-if="user['Still in Protected Groups'] === 'No'" class="inline-flex items-center px-3 py-1 rounded-full text-xs font-bold bg-orange-100 dark:bg-orange-900 text-orange-800 dark:text-orange-200" title="adminCount=1 is stale: the account is no longer in a protected group">STALE</span>
                                        <span v-else class="text-gray-500 dark:text-gray-400 text-xs">{{{{ user['Still in Protected Groups'] || 'N/A' }}}}</span>
                                    </td>
                                    <td class="px-4 py-4 whitespace-nowrap text-center">
                                        <span v-if="user['In Protected Users Group'] === 'Yes' || user['In Protected Users Group'] === 'YES'" 
                                              class="inline-flex items-center px-3 py-1 rounded-full text-xs font-bold bg-green-100 dark:bg-green-900 text-green-800 dark:text-green-200">
                                            ✓ YES
                                        </span>
                                        <span v-else class="inline-flex items-center px-3 py-1 rounded-full text-xs font-bold bg-red-100 dark:bg-red-900 text-red-800 dark:text-red-200">
                                            ✗ NO
                                        </span>
                                    </td>
                                    <td class="px-4 py-4 whitespace-nowrap text-sm">{{{{ user['Last Logon'] || 'N/A' }}}}</td>
                                    <td class="px-4 py-4 whitespace-nowrap">
                                        <span v-if="user['Risk Level'] === 'CRITICAL' || user['Risk Level'] === 'Critical'" class="badge badge-critical">CRITICAL</span>
                                        <span v-else-if="user['Risk Level'] === 'HIGH' || user['Risk Level'] === 'High'" class="badge badge-high">HIGH</span>
                                        <span v-else-if="user['Risk Level'] === 'MEDIUM' || user['Risk Level'] === 'Medium'" class="badge badge-medium">MEDIUM</span>
                                        <span v-else-if="user['Risk Level'] === 'INFO' || user['Risk Level'] === 'Info'" class="badge badge-info">INFO</span>
                                        <span v-else-if="user['Risk Level'] === 'LOW' || user['Risk Level'] === 'Low'" class="badge badge-low">LOW</span>
                                        <span v-else class="badge badge-low">{{{{ user['Risk Level'] }}}}</span>
                                    </td>
                                    <td class="px-4 py-4 text-sm max-w-md">
                                        <div class="text-gray-900 dark:text-gray-100 leading-relaxed">
                                            {{{{ user.Recommendations || 'N/A' }}}}
                                        </div>
                                    </td>
                                    <td class="px-4 py-4 text-sm max-w-md">
                                        <div class="text-gray-600 dark:text-gray-400 leading-relaxed italic">
                                            {{{{ user['Security Analysis'] || 'N/A' }}}}
                                        </div>
                                    </td>
                                </tr>
                                <tr v-if="paginatedProtectedUsers.length === 0">
                                    <td colspan="8" class="px-4 py-8 text-center text-gray-500 dark:text-gray-400">
                                        No privileged user accounts found
                                    </td>
                                </tr>
                            </tbody>
                        </table>
                    </div>
                    
                    <!-- Pagination Controls -->
                    <div v-if="protectedGroupsTotalPages > 1" class="flex items-center justify-between bg-gray-50 dark:bg-gray-700 px-4 py-3 mt-4 rounded-lg">
                        <div class="flex-1 flex justify-between items-center sm:hidden">
                            <button @click="protectedGroupsPrevPage()" :disabled="protectedGroupsCurrentPage === 1" class="pagination-btn">Previous</button>
                            <span class="text-sm text-gray-700 dark:text-gray-300">Page {{{{ protectedGroupsCurrentPage }}}} of {{{{ protectedGroupsTotalPages }}}}</span>
                            <button @click="protectedGroupsNextPage()" :disabled="protectedGroupsCurrentPage === protectedGroupsTotalPages" class="pagination-btn">Next</button>
                        </div>
                        <div class="hidden sm:flex-1 sm:flex sm:items-center sm:justify-between">
                            <div>
                                <p class="text-sm text-gray-700 dark:text-gray-300">
                                    Showing <span class="font-medium">{{{{ (protectedGroupsCurrentPage - 1) * protectedGroupsPerPage + 1 }}}}</span> to <span class="font-medium">{{{{ Math.min(protectedGroupsCurrentPage * protectedGroupsPerPage, unprotectedPrivilegedUsers.length) }}}}</span> of <span class="font-medium">{{{{ unprotectedPrivilegedUsers.length }}}}</span> user accounts
                                </p>
                            </div>
                            <div class="flex gap-2">
                                <button @click="protectedGroupsPrevPage()" :disabled="protectedGroupsCurrentPage === 1" class="pagination-btn">
                                    <i class="fas fa-chevron-left"></i> Previous
                                </button>
                                <span class="px-3 py-2 text-sm text-gray-700 dark:text-gray-300">
                                    Page {{{{ protectedGroupsCurrentPage }}}} of {{{{ protectedGroupsTotalPages }}}}
                                </span>
                                <button @click="protectedGroupsNextPage()" :disabled="protectedGroupsCurrentPage === protectedGroupsTotalPages" class="pagination-btn">
                                    Next <i class="fas fa-chevron-right"></i>
                                </button>
                            </div>
                        </div>
                    </div>
                    
                    <!-- Protected Groups Summary -->
                    <div v-if="protectedGroupObjects.length > 0" class="mt-6 bg-gray-50 dark:bg-gray-700 rounded-lg p-4">
                        <h3 class="text-sm font-semibold text-gray-900 dark:text-white mb-2">
                            <i class="fas fa-users-cog text-gray-600"></i> Default Tier-0 Groups ({{{{ protectedGroupObjects.length }}}})
                        </h3>
                        <p class="text-xs text-gray-600 dark:text-gray-400 mb-3">
                            These are built-in AdminSDHolder protected groups. Ensure all members of these groups are added to the Protected Users group.
                        </p>
                        <div class="flex flex-wrap gap-2">
                            <span v-for="group in protectedGroupObjects" :key="group['SAM Account Name']" 
                                  class="inline-flex items-center px-3 py-1 rounded-full text-xs font-medium bg-indigo-100 dark:bg-indigo-900 text-indigo-800 dark:text-indigo-200">
                                <i class="fas fa-users mr-1"></i> {{{{ group['SAM Account Name'] }}}}
                            </span>
                        </div>
                    </div>
                </div>

                <!-- Machine Account Quota -->
                <div id="machine-quota-section" v-if="machineAccountQuota > 0" class="bg-white dark:bg-gray-800 rounded-lg shadow p-6">
                    <h2 class="text-2xl font-bold text-gray-900 dark:text-white mb-4">
                        <i class="fas fa-server text-amber-600"></i> Machine Account Quota ({{{{ machineAccountQuota }}}})
                    </h2>
                    <div class="bg-amber-50 dark:bg-amber-900/20 border-l-4 border-amber-500 p-4 mb-6">
                        <h3 class="font-semibold text-amber-800 dark:text-amber-200 mb-2">🎯 Issue & Impact</h3>
                        <p class="text-amber-700 dark:text-amber-300 text-sm mb-3">
                            The ms-DS-MachineAccountQuota attribute controls how many computer accounts an authenticated user can join to the domain. When set above 0 (default is 10), any domain user can add workstations to Active Directory without administrative privileges, creating unauthorized attack surfaces.
                        </p>
                        <h3 class="font-semibold text-amber-800 dark:text-amber-200 mb-2">⚔️ Attacker Benefit</h3>
                        <p class="text-amber-700 dark:text-amber-300 text-sm mb-3">
                            Attackers with low-privileged access can join rogue computers to the domain, enabling Resource-Based Constrained Delegation (RBCD) attacks, computer account password hash harvesting, Kerberos delegation abuse, and establishing persistent footholds. Rogue computers bypass network access controls and monitoring.
                        </p>
                        <h3 class="font-semibold text-amber-800 dark:text-amber-200 mb-2">🔓 Exploitation Method</h3>
                        <p class="text-amber-700 dark:text-amber-300 text-sm mb-3">
                            Use PowerShell (<code>New-MachineAccount</code>), Impacket's <a target="_blank" href="https://github.com/fortra/impacket/blob/master/examples/addcomputer.py" class="tool-link">addcomputer.py</a>, or StandIn to add computer accounts. Configure RBCD using PowerView/PowerMad to enable impersonation attacks. Computer accounts have SPNs enabling Silver Ticket attacks and can be used for lateral movement via unconstrained delegation abuse.
                        </p>
                        <h3 class="font-semibold text-amber-800 dark:text-amber-200 mb-2">💡 Remediation</h3>
                        <p class="text-amber-700 dark:text-amber-300 text-sm">
                            <strong>Set ms-DS-MachineAccountQuota to 0:</strong> Use PowerShell: <code>Set-ADDomain -Identity (Get-ADDomain) -Replace @{{"ms-DS-MachineAccountQuota"="0"}}</code> or ADSI Edit to modify the domain object. This prevents non-administrative users from joining computers. Implement controlled computer creation through IT helpdesk workflows with proper approval processes. Regularly audit computer accounts for unauthorized additions using the <code>whenCreated</code> and <code>creator</code> attributes.
                        </p>
                    </div>
                    <div class="table-container">
                        <table class="min-w-full divide-y divide-gray-200 dark:divide-gray-700">
                            <thead>
                                <tr>
                                    <th class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase">Attribute</th>
                                    <th class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase">Current Value</th>
                                    <th class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase">Recommended</th>
                                    <th class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase">Risk Level</th>
                                </tr>
                            </thead>
                            <tbody class="divide-y divide-gray-200 dark:divide-gray-700">
                                <tr>
                                    <td class="px-6 py-4 whitespace-nowrap font-medium">ms-DS-MachineAccountQuota</td>
                                    <td class="px-6 py-4">
                                        <span class="text-red-600 dark:text-red-400 font-bold text-lg">{{{{ machineAccountQuota }}}}</span>
                                    </td>
                                    <td class="px-6 py-4">
                                        <span class="badge badge-none">0</span>
                                    </td>
                                    <td class="px-6 py-4">
                                        <span v-if="machineAccountQuota >= 10" class="badge badge-high">HIGH</span>
                                        <span v-else-if="machineAccountQuota > 0" class="badge badge-medium">MEDIUM</span>
                                        <span v-else class="badge badge-none">NONE</span>
                                    </td>
                                </tr>
                            </tbody>
                        </table>
                    </div>
                </div>

                <!-- Unconstrained Delegation Section -->
                <div id="unconstrained-delegation-section" v-if="unconstrainedDelegationAccounts.length > 0" class="bg-white dark:bg-gray-800 rounded-lg shadow p-6">
                    <h2 class="text-2xl font-bold text-gray-900 dark:text-white mb-4">
                        <i class="fas fa-user-secret text-red-600"></i> Unconstrained Delegation Accounts ({{{{ unconstrainedDelegationAccounts.length }}}})
                    </h2>
                    <div class="bg-red-50 dark:bg-red-900/20 border-l-4 border-red-500 p-4 mb-6">
                        <h3 class="font-semibold text-red-800 dark:text-red-200 mb-2">🎯 Issue & Impact</h3>
                        <p class="text-red-700 dark:text-red-300 text-sm mb-3">
                            Accounts with unconstrained delegation can impersonate any user in the domain who authenticates to them. When a user authenticates, their TGT is stored in the server's memory, allowing full domain compromise if the delegated account is breached. Risk levels: CRITICAL (enabled + privileged + active), HIGH (enabled + privileged OR active), MEDIUM (enabled but dormant), LOW (disabled).
                        </p>
                        <h3 class="font-semibold text-red-800 dark:text-red-200 mb-2">⚔️ Attacker Benefit</h3>
                        <p class="text-red-700 dark:text-red-300 text-sm mb-3">
                            Attackers who compromise an unconstrained delegation account can extract TGTs from LSASS memory and impersonate ANY domain user (including Domain Admins) who connects to the compromised system. Active accounts (recent logon ≤90 days) are higher risk as they're more likely to be targeted and have cached credentials.
                        </p>
                        <h3 class="font-semibold text-red-800 dark:text-red-200 mb-2">🔓 Exploitation Method</h3>
                        <p class="text-red-700 dark:text-red-300 text-sm mb-3">
                            Tools: Rubeus, Mimikatz (sekurlsa::tickets). Attacker forces or waits for privileged user authentication to the compromised server (printer bug, coercion techniques), extracts TGT using Mimikatz, performs Pass-the-Ticket to impersonate the privileged user. Works against Domain Admins, service accounts, and any other users.
                        </p>
                        <h3 class="font-semibold text-red-800 dark:text-red-200 mb-2">💡 Remediation</h3>
                        <p class="text-red-700 dark:text-red-300 text-sm">
                            <strong>Prioritize by risk level:</strong> Address CRITICAL (enabled + privileged + active) first. Migrate to constrained delegation (RBCD) or traditional constrained delegation instead. Add privileged accounts to "Protected Users" security group. Mark sensitive accounts as "Account is sensitive and cannot be delegated." Only Domain Controllers should have unconstrained delegation. Consider disabling dormant accounts. Review LogonAge to identify actively used vs. dormant delegated accounts.
                        </p>
                    </div>
                    <div class="overflow-x-auto">
                        <table class="min-w-full divide-y divide-gray-200 dark:divide-gray-700">
                            <thead class="bg-gray-50 dark:bg-gray-700">
                                <tr>
                                    <th @click="sortDelegation('Type')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700">
                                        Type <i v-if="delegationSortColumn === 'Type'" :class="delegationSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                    </th>
                                    <th @click="sortDelegation('Name')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700">
                                        Name <i v-if="delegationSortColumn === 'Name'" :class="delegationSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                    </th>
                                    <th @click="sortDelegation('IPv4Address')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700">
                                        IP Address <i v-if="delegationSortColumn === 'IPv4Address'" :class="delegationSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                    </th>
                                    <th @click="sortDelegation('Delegation Type')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700">
                                        Delegation <i v-if="delegationSortColumn === 'Delegation Type'" :class="delegationSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                    </th>
                                    <th @click="sortDelegation('Delegation Protocol')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700">
                                        Protocol <i v-if="delegationSortColumn === 'Delegation Protocol'" :class="delegationSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                    </th>
                                    <th @click="sortDelegation('AdminCount')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700" title="AdminCount=1 indicates membership in protected administrative groups (Domain Admins, Enterprise Admins, etc.)">
                                        Privileged <i v-if="delegationSortColumn === 'AdminCount'" :class="delegationSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                    </th>
                                    <th @click="sortDelegation('Enabled')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700">
                                        Enabled <i v-if="delegationSortColumn === 'Enabled'" :class="delegationSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                    </th>
                                    <th @click="sortDelegation('Logon Age (days)')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700" title="Days since last logon - active (≤90) vs dormant (>90)">
                                        LogonAge <i v-if="delegationSortColumn === 'Logon Age (days)'" :class="delegationSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                    </th>
                                    <th @click="sortDelegation('Risk Level')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700">
                                        Risk <i v-if="delegationSortColumn === 'Risk Level'" :class="delegationSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                    </th>
                                </tr>
                            </thead>
                            <tbody class="divide-y divide-gray-200 dark:divide-gray-700">
                                <tr v-for="account in paginatedUnconstrainedDelegation" :key="account.DN">
                                    <td class="px-6 py-4">
                                        <span v-if="account.Type === 'User'" class="badge badge-info">User</span>
                                        <span v-else class="badge badge-purple">Computer</span>
                                    </td>
                                    <td class="px-6 py-4">
                                        <div class="font-medium">{{{{ account.Name }}}}</div>
                                        <div v-if="account['DNS Hostname']" class="text-xs text-gray-500 dark:text-gray-400">{{{{ account['DNS Hostname'] }}}}</div>
                                        <div v-if="account['Operating System']" class="text-xs text-gray-500 dark:text-gray-400">{{{{ account['Operating System'] }}}}</div>
                                    </td>
                                    <td class="px-6 py-4 text-sm">{{{{ account['IPv4Address'] || '-' }}}}</td>
                                    <td class="px-6 py-4">
                                        <span class="badge badge-warning">{{{{ account['Delegation Type'] || 'Unconstrained' }}}}</span>
                                    </td>
                                    <td class="px-6 py-4 text-sm">{{{{ account['Delegation Protocol'] || '-' }}}}</td>
                                    <td class="px-6 py-4">
                                        <span v-if="account.AdminCount === '1'" class="badge badge-critical" title="Member of protected administrative groups">Yes</span>
                                        <span v-else class="badge badge-none">No</span>
                                    </td>
                                    <td class="px-6 py-4">
                                        <span v-if="account.Enabled === 'True' || account.Enabled === 'TRUE'" class="badge badge-high">Yes</span>
                                        <span v-else class="badge badge-none">No</span>
                                    </td>
                                    <td class="px-6 py-4">
                                        <span v-if="parseInt(account['Logon Age (days)']) <= 90" class="badge badge-high" title="Active - logged in recently">{{{{ account['Logon Age (days)'] || '-' }}}}</span>
                                        <span v-else-if="account['Logon Age (days)']" class="badge badge-medium" title="Dormant - no recent logon">{{{{ account['Logon Age (days)'] }}}}</span>
                                        <span v-else class="text-sm text-gray-500">Never</span>
                                    </td>
                                    <td class="px-6 py-4">
                                        <span v-if="account['Risk Level'] === 'CRITICAL'" class="badge badge-critical">CRITICAL</span>
                                        <span v-else-if="account['Risk Level'] === 'HIGH'" class="badge badge-high">HIGH</span>
                                        <span v-else-if="account['Risk Level'] === 'MEDIUM'" class="badge badge-medium">MEDIUM</span>
                                        <span v-else class="badge badge-low">LOW</span>
                                    </td>
                                </tr>
                            </tbody>
                        </table>
                    </div>
                    <div v-if="unconstrainedDelegationAccounts.length > itemsPerPage" class="flex justify-between items-center py-4">
                        <div class="text-sm text-gray-500 dark:text-gray-400">
                            Showing {{{{ ((unconstrainedDelegationPage - 1) * itemsPerPage) + 1 }}}} to {{{{ Math.min(unconstrainedDelegationPage * itemsPerPage, unconstrainedDelegationAccounts.length) }}}} of {{{{ unconstrainedDelegationAccounts.length }}}} accounts
                        </div>
                        <div class="flex gap-2">
                            <button @click="unconstrainedDelegationPage = Math.max(1, unconstrainedDelegationPage - 1)" :disabled="unconstrainedDelegationPage === 1" 
                                    class="px-3 py-1 rounded bg-blue-600 text-white disabled:bg-gray-400">
                                <i class="fas fa-chevron-left"></i> Previous
                            </button>
                            <span class="px-3 py-1">Page {{{{ unconstrainedDelegationPage }}}} of {{{{ Math.ceil(unconstrainedDelegationAccounts.length / itemsPerPage) }}}}</span>
                            <button @click="unconstrainedDelegationPage = Math.min(Math.ceil(unconstrainedDelegationAccounts.length / itemsPerPage), unconstrainedDelegationPage + 1)" 
                                    :disabled="unconstrainedDelegationPage >= Math.ceil(unconstrainedDelegationAccounts.length / itemsPerPage)"
                                    class="px-3 py-1 rounded bg-blue-600 text-white disabled:bg-gray-400">
                                Next <i class="fas fa-chevron-right"></i>
                            </button>
                        </div>
                    </div>
                </div>
                <div id="constrained-delegation-section" v-if="constrainedDelegationRisks.length > 0" class="bg-white dark:bg-gray-800 rounded-lg shadow p-6">
                    <h2 class="text-2xl font-bold text-gray-900 dark:text-white mb-4">
                        <i class="fas fa-exchange-alt text-orange-600"></i> Constrained Delegation Accounts ({{{{ constrainedDelegationRisks.length }}}})
                    </h2>
                    <div class="bg-orange-50 dark:bg-orange-900/20 border-l-4 border-orange-500 p-4 mb-6">
                        <h3 class="font-semibold text-orange-800 dark:text-orange-200 mb-2">🎯 Issue & Impact</h3>
                        <p class="text-orange-700 dark:text-orange-300 text-sm mb-3">
                            Constrained delegation restricts delegation to specific services via msDS-AllowedToDelegateTo. Protocol transition (TrustedToAuthForDelegation / "Any" protocol) is CRITICAL as it allows delegation using any authentication method. Service Principal Names (SPNs) are customizable by AD admins - common high-value targets include LDAP/ (DCSync), CIFS/HOST/ (file access, remote execution), MSSQL/ (database, xp_cmdshell), HTTP/WSMAN/ (web services, PowerShell remoting), and TERMSRV/ (RDP). Risk levels: CRITICAL (protocol transition + enabled OR delegation to DCs), HIGH (sensitive services + enabled), MEDIUM (high-risk services OR disabled critical services), LOW (disabled + non-critical).
                        </p>
                        <h3 class="font-semibold text-orange-800 dark:text-orange-200 mb-2">⚔️ Attacker Benefit</h3>
                        <p class="text-orange-700 dark:text-orange-300 text-sm mb-3">
                            Attackers can request service tickets (TGS) on behalf of ANY user (including Domain Admins) to the constrained services. LDAP delegation enables AD modifications and DCSync. CIFS/HOST delegation to DCs enables file access and scheduled task creation. MSSQL delegation grants database access and potential command execution. WSMAN/TERMSRV delegation allows remote system access. Protocol transition eliminates the need for forwardable TGT.
                        </p>
                        <h3 class="font-semibold text-orange-800 dark:text-orange-200 mb-2">🔓 Exploitation Method</h3>
                        <p class="text-orange-700 dark:text-orange-300 text-sm mb-3">
                            Tools: Rubeus (s4u), Impacket (getST.py). Attacker uses S4U2Self and S4U2Proxy Kerberos extensions to obtain service tickets for privileged users. If protocol transition is enabled, attacker doesn't need forwardable TGT - any authentication works. Example: delegation to MSSQL/sqlserver.domain.com allows impersonating Domain Admin to execute xp_cmdshell. Can bypass "Protected Users" in some configurations.
                        </p>
                        <h3 class="font-semibold text-orange-800 dark:text-orange-200 mb-2">💡 Remediation</h3>
                        <p class="text-orange-700 dark:text-orange-300 text-sm">
                            <strong>Prioritize by risk:</strong> Address CRITICAL (protocol transition, delegation to DCs) first, then HIGH (LDAP/CIFS/HOST to any server). Remove unnecessary delegations. Disable protocol transition (TrustedToAuthForDelegation) unless absolutely required. Use resource-based constrained delegation (RBCD) with explicit allow lists instead of traditional constrained delegation. Mark privileged accounts as "Account is sensitive and cannot be delegated." Regularly audit msDS-AllowedToDelegateTo attribute. Services showing "Any" require immediate investigation. Consider disabling dormant delegated accounts.
                        </p>
                    </div>
                    <div class="overflow-x-auto">
                        <table class="min-w-full divide-y divide-gray-200 dark:divide-gray-700">
                            <thead class="bg-gray-50 dark:bg-gray-700">
                                <tr>
                                    <th @click="sortDelegation('Type')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700">
                                        Type <i v-if="delegationSortColumn === 'Type'" :class="delegationSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                    </th>
                                    <th @click="sortDelegation('Name')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700">
                                        Name <i v-if="delegationSortColumn === 'Name'" :class="delegationSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                    </th>
                                    <th @click="sortDelegation('IPv4Address')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700">
                                        IP Address <i v-if="delegationSortColumn === 'IPv4Address'" :class="delegationSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                    </th>
                                    <th @click="sortDelegation('Delegation Services')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700">
                                        Delegation <i v-if="delegationSortColumn === 'Delegation Services'" :class="delegationSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                    </th>
                                    <th @click="sortDelegation('Delegation Protocol')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700" title="'Any' indicates protocol transition (TrustedToAuthForDelegation) is enabled">
                                        Protocol <i v-if="delegationSortColumn === 'Delegation Protocol'" :class="delegationSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                    </th>
                                    <th @click="sortDelegation('AdminCount')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700" title="AdminCount=1 indicates membership in protected administrative groups">
                                        Privileged <i v-if="delegationSortColumn === 'AdminCount'" :class="delegationSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                    </th>
                                    <th @click="sortDelegation('Enabled')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700">
                                        Enabled <i v-if="delegationSortColumn === 'Enabled'" :class="delegationSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                    </th>
                                    <th @click="sortDelegation('Logon Age (days)')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700" title="Days since last logon - active (≤90) vs dormant (>90)">
                                        LogonAge <i v-if="delegationSortColumn === 'Logon Age (days)'" :class="delegationSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                    </th>
                                    <th @click="sortDelegation('Risk Level')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700">
                                        Risk <i v-if="delegationSortColumn === 'Risk Level'" :class="delegationSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                    </th>
                                </tr>
                            </thead>
                            <tbody class="divide-y divide-gray-200 dark:divide-gray-700">
                                <tr v-for="account in paginatedConstrainedDelegation" :key="account.DN">
                                    <td class="px-6 py-4">
                                        <span v-if="account.Type === 'User'" class="badge badge-info">User</span>
                                        <span v-else class="badge badge-purple">Computer</span>
                                    </td>
                                    <td class="px-6 py-4">
                                        <div class="font-medium">{{{{ account.Name }}}}</div>
                                        <div v-if="account['DNS Hostname']" class="text-xs text-gray-500 dark:text-gray-400">{{{{ account['DNS Hostname'] }}}}</div>
                                        <div v-if="account['Operating System']" class="text-xs text-gray-500 dark:text-gray-400">{{{{ account['Operating System'] }}}}</div>
                                    </td>
                                    <td class="px-6 py-4 text-sm">{{{{ account['IPv4Address'] || '-' }}}}</td>
                                    <td class="px-6 py-4 text-sm max-w-md" :title="account['Delegation Services']">
                                        <span v-if="account['Delegation Services'] === 'Any'" class="badge badge-critical">ANY (Proto Transition!)</span>
                                        <span v-else class="truncate block">{{{{ account['Delegation Services'] }}}}</span>
                                    </td>
                                    <td class="px-6 py-4">
                                        <span v-if="account['Delegation Protocol'] === 'Any'" class="badge badge-critical" title="Protocol Transition enabled - can delegate with ANY auth method">Any</span>
                                        <span v-else class="badge badge-amber">{{{{ account['Delegation Protocol'] || 'Kerberos' }}}}</span>
                                    </td>
                                    <td class="px-6 py-4">
                                        <span v-if="account.AdminCount === '1'" class="badge badge-critical" title="Member of protected administrative groups">Yes</span>
                                        <span v-else class="badge badge-none">No</span>
                                    </td>
                                    <td class="px-6 py-4">
                                        <span v-if="account.Enabled === 'True' || account.Enabled === 'TRUE'" class="badge badge-high">Yes</span>
                                        <span v-else class="badge badge-none">No</span>
                                    </td>
                                    <td class="px-6 py-4">
                                        <span v-if="parseInt(account['Logon Age (days)']) <= 90" class="badge badge-high" title="Active - logged in recently">{{{{ account['Logon Age (days)'] || '-' }}}}</span>
                                        <span v-else-if="account['Logon Age (days)']" class="badge badge-medium" title="Dormant - no recent logon">{{{{ account['Logon Age (days)'] }}}}</span>
                                        <span v-else class="text-sm text-gray-500">Never</span>
                                    </td>
                                    <td class="px-6 py-4">
                                        <span v-if="account['Risk Level'] === 'CRITICAL'" class="badge badge-critical">CRITICAL</span>
                                        <span v-else-if="account['Risk Level'] === 'HIGH'" class="badge badge-high">HIGH</span>
                                        <span v-else-if="account['Risk Level'] === 'MEDIUM'" class="badge badge-medium">MEDIUM</span>
                                        <span v-else class="badge badge-low">LOW</span>
                                    </td>
                                </tr>
                            </tbody>
                        </table>
                    </div>
                    <div v-if="constrainedDelegationRisks.length > itemsPerPage" class="flex justify-between items-center py-4">
                        <div class="text-sm text-gray-500 dark:text-gray-400">
                            Showing {{{{ ((constrainedDelegationPage - 1) * itemsPerPage) + 1 }}}} to {{{{ Math.min(constrainedDelegationPage * itemsPerPage, constrainedDelegationRisks.length) }}}} of {{{{ constrainedDelegationRisks.length }}}} accounts
                        </div>
                        <div class="flex gap-2">
                            <button @click="constrainedDelegationPage = Math.max(1, constrainedDelegationPage - 1)" :disabled="constrainedDelegationPage === 1" 
                                    class="px-3 py-1 rounded bg-blue-600 text-white disabled:bg-gray-400">
                                <i class="fas fa-chevron-left"></i> Previous
                            </button>
                            <span class="px-3 py-1">Page {{{{ constrainedDelegationPage }}}} of {{{{ Math.ceil(constrainedDelegationRisks.length / itemsPerPage) }}}}</span>
                            <button @click="constrainedDelegationPage = Math.min(Math.ceil(constrainedDelegationRisks.length / itemsPerPage), constrainedDelegationPage + 1)" 
                                    :disabled="constrainedDelegationPage >= Math.ceil(constrainedDelegationRisks.length / itemsPerPage)"
                                    class="px-3 py-1 rounded bg-blue-600 text-white disabled:bg-gray-400">
                                Next <i class="fas fa-chevron-right"></i>
                            </button>
                        </div>
                    </div>
                </div>
                <div id="sidhistory-section" v-if="objectsWithSIDHistory.length > 0" class="bg-white dark:bg-gray-800 rounded-lg shadow p-6">
                    <h2 class="text-2xl font-bold text-gray-900 dark:text-white mb-4">
                        <i class="fas fa-history text-purple-600"></i> Objects with SID History ({{{{ objectsWithSIDHistory.length }}}})
                    </h2>
                    <div class="bg-purple-50 dark:bg-purple-900/20 border-l-4 border-purple-500 p-4 mb-6">
                        <h3 class="font-semibold text-purple-800 dark:text-purple-200 mb-2">🎯 Issue & Impact</h3>
                        <p class="text-purple-700 dark:text-purple-300 text-sm mb-3">
                            SID History attributes allow objects to retain access rights from previous domains after migration. However, SID History can be abused to inject privileged SIDs (e.g., Domain Admins) or maintain persistence through foreign domain SIDs after domain trusts are removed.
                        </p>
                        <h3 class="font-semibold text-purple-800 dark:text-purple-200 mb-2">⚔️ Attacker Benefit</h3>
                        <p class="text-purple-700 dark:text-purple-300 text-sm mb-3">
                            Attackers with sufficient privileges can inject arbitrary SIDs into SID History, effectively granting themselves Domain Admin or Enterprise Admin rights without modifying group memberships. SID History bypasses traditional group membership auditing and can persist across password changes.
                        </p>
                        <h3 class="font-semibold text-purple-800 dark:text-purple-200 mb-2">🔓 Exploitation Method</h3>
                        <p class="text-purple-700 dark:text-purple-300 text-sm mb-3">
                            Tools: Mimikatz (sid::add), PowerView, ADModule. Attackers with DCSync rights or DC compromise can add privileged SIDs to their account's SID History. During Kerberos authentication, all SIDs in SID History are added to the user's access token, granting immediate privileged access. SID filtering on trusts can be bypassed using Enterprise Admins SID.
                        </p>
                        <h3 class="font-semibold text-purple-800 dark:text-purple-200 mb-2">💡 Remediation</h3>
                        <p class="text-purple-700 dark:text-purple-300 text-sm">
                            <strong>Remove unnecessary SID History:</strong> After domain migrations are complete, clear SID History attributes using PowerShell (Set-ADUser -Clear sIDHistory). Enable SID filtering on all external domain trusts. Monitor and alert on SID History modifications using SIEM. Regularly audit SID History, especially checking for privileged SIDs (500-519 range) or foreign domain SIDs.
                        </p>
                    </div>
                    <div class="overflow-x-auto">
                        <table class="min-w-full divide-y divide-gray-200 dark:divide-gray-700">
                            <thead class="bg-gray-50 dark:bg-gray-700">
                                <tr>
                                    <th @click="sortSIDHistory('Type')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700">
                                        Type <i v-if="sidHistorySortColumn === 'Type'" :class="sidHistorySortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                    </th>
                                    <th @click="sortSIDHistory('Name')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700">
                                        Name <i v-if="sidHistorySortColumn === 'Name'" :class="sidHistorySortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                    </th>
                                    <th class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase">
                                        SID History
                                    </th>
                                    <th @click="sortSIDHistory('Foreign Domain')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700">
                                        Foreign <i v-if="sidHistorySortColumn === 'Foreign Domain'" :class="sidHistorySortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                    </th>
                                    <th @click="sortSIDHistory('Privileged SID')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700">
                                        Privileged <i v-if="sidHistorySortColumn === 'Privileged SID'" :class="sidHistorySortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                    </th>
                                    <th @click="sortSIDHistory('Risk Level')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700">
                                        Risk <i v-if="sidHistorySortColumn === 'Risk Level'" :class="sidHistorySortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                    </th>
                                </tr>
                            </thead>
                            <tbody class="divide-y divide-gray-200 dark:divide-gray-700">
                                <tr v-for="obj in paginatedSIDHistory" :key="obj.DN">
                                    <td class="px-6 py-4">
                                        <span v-if="obj.Type === 'User'" class="badge badge-info">User</span>
                                        <span v-else-if="obj.Type === 'Computer'" class="badge badge-purple">Computer</span>
                                        <span v-else class="badge badge-cyan">Group</span>
                                    </td>
                                    <td class="px-6 py-4 font-medium">{{{{ obj.Name }}}}</td>
                                    <td class="px-6 py-4 text-xs font-mono max-w-xs truncate" :title="obj.SIDHistory">
                                        {{{{ obj.SIDHistory }}}}
                                    </td>
                                    <td class="px-6 py-4">
                                        <span v-if="obj['Foreign Domain'] === 'Yes'" class="badge badge-high">Yes</span>
                                        <span v-else class="badge badge-none">No</span>
                                    </td>
                                    <td class="px-6 py-4">
                                        <span v-if="obj['Privileged SID'] === 'Yes'" class="badge badge-critical">Yes</span>
                                        <span v-else-if="obj['Privileged SID'] === 'No'" class="badge badge-none">No</span>
                                        <span v-else class="badge badge-none">N/A</span>
                                    </td>
                                    <td class="px-6 py-4">
                                        <span v-if="obj['Risk Level'] === 'CRITICAL'" class="badge badge-critical">CRITICAL</span>
                                        <span v-else-if="obj['Risk Level'] === 'HIGH'" class="badge badge-high">HIGH</span>
                                        <span v-else class="badge badge-medium">MEDIUM</span>
                                    </td>
                                </tr>
                            </tbody>
                        </table>
                    </div>
                    <div v-if="objectsWithSIDHistory.length > itemsPerPage" class="flex justify-between items-center py-4">
                        <div class="text-sm text-gray-500 dark:text-gray-400">
                            Showing {{{{ ((sidHistoryPage - 1) * itemsPerPage) + 1 }}}} to {{{{ Math.min(sidHistoryPage * itemsPerPage, objectsWithSIDHistory.length) }}}} of {{{{ objectsWithSIDHistory.length }}}} objects
                        </div>
                        <div class="flex gap-2">
                            <button @click="sidHistoryPage = Math.max(1, sidHistoryPage - 1)" :disabled="sidHistoryPage === 1" 
                                    class="px-3 py-1 rounded bg-blue-600 text-white disabled:bg-gray-400">
                                <i class="fas fa-chevron-left"></i> Previous
                            </button>
                            <span class="px-3 py-1">Page {{{{ sidHistoryPage }}}} of {{{{ Math.ceil(objectsWithSIDHistory.length / itemsPerPage) }}}}</span>
                            <button @click="sidHistoryPage = Math.min(Math.ceil(objectsWithSIDHistory.length / itemsPerPage), sidHistoryPage + 1)" 
                                    :disabled="sidHistoryPage >= Math.ceil(objectsWithSIDHistory.length / itemsPerPage)"
                                    class="px-3 py-1 rounded bg-blue-600 text-white disabled:bg-gray-400">
                                Next <i class="fas fa-chevron-right"></i>
                            </button>
                        </div>
                    </div>
                </div>
                <div id="foreign-principals-section" v-if="foreignSecurityPrincipals.length > 0" class="bg-white dark:bg-gray-800 rounded-lg shadow p-6">
                    <h2 class="text-2xl font-bold text-gray-900 dark:text-white mb-4">
                        <i class="fas fa-globe text-pink-600"></i> Foreign Security Principals in Privileged Groups ({{{{ foreignSecurityPrincipals.length }}}})
                    </h2>
                    <div class="bg-pink-50 dark:bg-pink-900/20 border-l-4 border-pink-500 p-4 mb-6">
                        <h3 class="font-semibold text-pink-800 dark:text-pink-200 mb-2">🎯 Issue & Impact</h3>
                        <p class="text-pink-700 dark:text-pink-300 text-sm mb-3">
                            Foreign Security Principals (FSPs) represent accounts from external trusted domains. When present in privileged groups, they create cross-domain privilege escalation paths. Compromise of the trusted domain leads to compromise of the trusting domain through FSP memberships. Even parent-child domain trusts carry risk: if the forest root is compromised, all child domains are compromised.
                        </p>
                        <h3 class="font-semibold text-pink-800 dark:text-pink-200 mb-2">⚔️ Attacker Benefit</h3>
                        <p class="text-pink-700 dark:text-pink-300 text-sm mb-3">
                            Attackers who compromise any trusted domain can leverage FSP memberships to gain privileged access in the trusting domain. This enables lateral movement across domain boundaries and forest-wide privilege escalation. Foreign admin accounts are often overlooked in security audits. CRITICAL findings indicate external domain access; HIGH indicates unexpected cross-domain access; MEDIUM indicates architectural forest trusts that still represent real risk.
                        </p>
                        <h3 class="font-semibold text-pink-800 dark:text-pink-200 mb-2">🔓 Exploitation Method</h3>
                        <p class="text-pink-700 dark:text-pink-300 text-sm mb-3">
                            Tools: BloodHound, PowerView, ADExplorer. Attackers use domain trust relationships to authenticate as foreign principals. Once authenticated, they inherit all group memberships including privileged groups. Parent domain compromise is particularly dangerous as it provides forest-wide administrative access. FSPs can be used for persistence even if trust is later broken.
                        </p>
                        <h3 class="font-semibold text-pink-800 dark:text-pink-200 mb-2">💡 Remediation</h3>
                        <p class="text-pink-700 dark:text-pink-300 text-sm">
                            <strong>Prioritize by risk level:</strong> Address CRITICAL (external domains) and HIGH (unexpected cross-domain access) immediately. For MEDIUM findings (parent domain trusts), document and monitor, ensure forest root domain has strong security controls. Enable SID filtering on all external trusts. Use selective authentication on forest trusts. Implement tiered administration model. Regularly audit group memberships for foreign SIDs.
                        </p>
                    </div>
                    <div class="overflow-x-auto">
                        <table class="min-w-full divide-y divide-gray-200 dark:divide-gray-700">
                            <thead class="bg-gray-50 dark:bg-gray-700">
                                <tr>
                                    <th @click="sortForeignPrincipals('Group Name')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700">
                                        Group <i v-if="foreignPrincipalsSortColumn === 'Group Name'" :class="foreignPrincipalsSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                    </th>
                                    <th @click="sortForeignPrincipals('Member Name')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700">
                                        Member <i v-if="foreignPrincipalsSortColumn === 'Member Name'" :class="foreignPrincipalsSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                    </th>
                                    <th class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase">
                                        Foreign SID
                                    </th>
                                    <th @click="sortForeignPrincipals('Account Type')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700">
                                        Type <i v-if="foreignPrincipalsSortColumn === 'Account Type'" :class="foreignPrincipalsSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                    </th>
                                    <th @click="sortForeignPrincipals('Risk Level')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700">
                                        Risk <i v-if="foreignPrincipalsSortColumn === 'Risk Level'" :class="foreignPrincipalsSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                    </th>
                                </tr>
                            </thead>
                            <tbody class="divide-y divide-gray-200 dark:divide-gray-700">
                                <tr v-for="fsp in paginatedForeignPrincipals" :key="fsp['Member SID']">
                                    <td class="px-6 py-4 font-medium">{{{{ fsp['Group Name'] }}}}</td>
                                    <td class="px-6 py-4">{{{{ fsp['Member Name'] }}}}</td>
                                    <td class="px-6 py-4 text-xs font-mono max-w-xs truncate" :title="fsp['Member SID']">
                                        {{{{ fsp['Member SID'] }}}}
                                    </td>
                                    <td class="px-6 py-4">
                                        <span class="badge badge-info">{{{{ fsp['Account Type'] || 'Unknown' }}}}</span>
                                    </td>
                                    <td class="px-6 py-4">
                                        <span v-if="fsp['Risk Level'] === 'CRITICAL'" class="badge badge-critical">CRITICAL</span>
                                        <span v-else-if="fsp['Risk Level'] === 'HIGH'" class="badge badge-high">HIGH</span>
                                        <span v-else-if="fsp['Risk Level'] === 'MEDIUM'" class="badge badge-medium">MEDIUM</span>
                                        <span v-else class="badge badge-low">LOW</span>
                                    </td>
                                </tr>
                            </tbody>
                        </table>
                    </div>
                    <div v-if="foreignSecurityPrincipals.length > itemsPerPage" class="flex justify-between items-center py-4">
                        <div class="text-sm text-gray-500 dark:text-gray-400">
                            Showing {{{{ ((foreignPrincipalsPage - 1) * itemsPerPage) + 1 }}}} to {{{{ Math.min(foreignPrincipalsPage * itemsPerPage, foreignSecurityPrincipals.length) }}}} of {{{{ foreignSecurityPrincipals.length }}}} principals
                        </div>
                        <div class="flex gap-2">
                            <button @click="foreignPrincipalsPage = Math.max(1, foreignPrincipalsPage - 1)" :disabled="foreignPrincipalsPage === 1" 
                                    class="px-3 py-1 rounded bg-blue-600 text-white disabled:bg-gray-400">
                                <i class="fas fa-chevron-left"></i> Previous
                            </button>
                            <span class="px-3 py-1">Page {{{{ foreignPrincipalsPage }}}} of {{{{ Math.ceil(foreignSecurityPrincipals.length / itemsPerPage) }}}}</span>
                            <button @click="foreignPrincipalsPage = Math.min(Math.ceil(foreignSecurityPrincipals.length / itemsPerPage), foreignPrincipalsPage + 1)" 
                                    :disabled="foreignPrincipalsPage >= Math.ceil(foreignSecurityPrincipals.length / itemsPerPage)"
                                    class="px-3 py-1 rounded bg-blue-600 text-white disabled:bg-gray-400">
                                Next <i class="fas fa-chevron-right"></i>
                            </button>
                        </div>
                    </div>
                </div>
                <div id="gmsa-vulnerabilities-section" v-if="vulnerableGMSA.length > 0" class="bg-white dark:bg-gray-800 rounded-lg shadow p-6">
                    <h2 class="text-2xl font-bold text-gray-900 dark:text-white mb-4">
                        <i class="fas fa-user-cog text-yellow-600"></i> gMSA Misconfigurations ({{{{ vulnerableGMSA.length }}}})
                    </h2>
                    <div class="bg-yellow-50 dark:bg-yellow-900/20 border-l-4 border-yellow-500 p-4 mb-6">
                        <h3 class="font-semibold text-yellow-800 dark:text-yellow-200 mb-2">🎯 Issue & Impact</h3>
                        <p class="text-yellow-700 dark:text-yellow-300 text-sm mb-3">
                            Group Managed Service Accounts (gMSA) are designed to provide automatic password management with 120-character passwords. However, misconfigured permissions allowing unauthorized retrieval of gMSA passwords can grant attackers access to service credentials and any systems/services using these accounts.
                        </p>
                        <h3 class="font-semibold text-yellow-800 dark:text-yellow-200 mb-2">⚔️ Attacker Benefit</h3>
                        <p class="text-yellow-700 dark:text-yellow-300 text-sm mb-3">
                            Attackers who can retrieve gMSA passwords gain access to service accounts without needing to crack passwords. Over-permissioned gMSAs (readable by Domain Users or Everyone) allow any domain user to impersonate the service. If the gMSA has elevated privileges or delegation, attackers can escalate to Domain Admin.
                        </p>
                        <h3 class="font-semibold text-yellow-800 dark:text-yellow-200 mb-2">🔓 Exploitation Method</h3>
                        <p class="text-yellow-700 dark:text-yellow-300 text-sm mb-3">
                            Tools: PowerView, ADModule (Get-ADServiceAccount), DSInternals. Attacker queries msDS-ManagedPassword attribute to retrieve current gMSA password. No cracking required - password is provided by AD. Attacker authenticates as gMSA account, inheriting all service permissions and delegations. Password theft is logged minimally compared to Kerberoasting.
                        </p>
                        <h3 class="font-semibold text-yellow-800 dark:text-yellow-200 mb-2">💡 Remediation</h3>
                        <p class="text-yellow-700 dark:text-yellow-300 text-sm">
                            <strong>Restrict gMSA password retrieval:</strong> Configure PrincipalsAllowedToRetrieveManagedPassword to only include specific computer accounts that host the service. Remove broad groups like Domain Users, Authenticated Users, or Everyone. Review and restrict write permissions on gMSA objects. Monitor msDS-ManagedPassword attribute access. Ensure password rotation intervals are appropriate (default 30 days).
                        </p>
                    </div>
                    <div class="overflow-x-auto">
                        <table class="min-w-full divide-y divide-gray-200 dark:divide-gray-700">
                            <thead class="bg-gray-50 dark:bg-gray-700">
                                <tr>
                                    <th @click="sortGMSAVuln('Name')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700">
                                        Name <i v-if="gmsaVulnSortColumn === 'Name'" :class="gmsaVulnSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                    </th>
                                    <th class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase">
                                        Allowed To Retrieve
                                    </th>
                                    <th class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase">
                                        Issues
                                    </th>
                                    <th @click="sortGMSAVuln('Password Age (days)')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700">
                                        Pwd Age <i v-if="gmsaVulnSortColumn === 'Password Age (days)'" :class="gmsaVulnSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                    </th>
                                    <th @click="sortGMSAVuln('Risk Level')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700">
                                        Risk <i v-if="gmsaVulnSortColumn === 'Risk Level'" :class="gmsaVulnSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                    </th>
                                </tr>
                            </thead>
                            <tbody class="divide-y divide-gray-200 dark:divide-gray-700">
                                <tr v-for="gmsa in paginatedGMSAVuln" :key="gmsa.DN">
                                    <td class="px-6 py-4 font-medium">{{{{ gmsa.Name }}}}</td>
                                    <td class="px-6 py-4 text-sm max-w-xs truncate" :title="gmsa['Allowed To Retrieve']">
                                        {{{{ gmsa['Allowed To Retrieve'] || 'N/A' }}}}
                                    </td>
                                    <td class="px-6 py-4 text-sm max-w-xs truncate" :title="gmsa.Issues">
                                        {{{{ gmsa.Issues }}}}
                                    </td>
                                    <td class="px-6 py-4">
                                        {{{{ gmsa['Password Age (days)'] || 'N/A' }}}}
                                    </td>
                                    <td class="px-6 py-4">
                                        <span v-if="gmsa['Risk Level'] === 'HIGH'" class="badge badge-high">HIGH</span>
                                        <span v-else-if="gmsa['Risk Level'] === 'MEDIUM'" class="badge badge-medium">MEDIUM</span>
                                        <span v-else class="badge badge-low">LOW</span>
                                    </td>
                                </tr>
                            </tbody>
                        </table>
                    </div>
                    <div v-if="vulnerableGMSA.length > itemsPerPage" class="flex justify-between items-center py-4">
                        <div class="text-sm text-gray-500 dark:text-gray-400">
                            Showing {{{{ ((gmsaVulnPage - 1) * itemsPerPage) + 1 }}}} to {{{{ Math.min(gmsaVulnPage * itemsPerPage, vulnerableGMSA.length) }}}} of {{{{ vulnerableGMSA.length }}}} gMSAs
                        </div>
                        <div class="flex gap-2">
                            <button @click="gmsaVulnPage = Math.max(1, gmsaVulnPage - 1)" :disabled="gmsaVulnPage === 1" 
                                    class="px-3 py-1 rounded bg-blue-600 text-white disabled:bg-gray-400">
                                <i class="fas fa-chevron-left"></i> Previous
                            </button>
                            <span class="px-3 py-1">Page {{{{ gmsaVulnPage }}}} of {{{{ Math.ceil(vulnerableGMSA.length / itemsPerPage) }}}}</span>
                            <button @click="gmsaVulnPage = Math.min(Math.ceil(vulnerableGMSA.length / itemsPerPage), gmsaVulnPage + 1)" 
                                    :disabled="gmsaVulnPage >= Math.ceil(vulnerableGMSA.length / itemsPerPage)"
                                    class="px-3 py-1 rounded bg-blue-600 text-white disabled:bg-gray-400">
                                Next <i class="fas fa-chevron-right"></i>
                            </button>
                        </div>
                    </div>
                </div>
                <div id="legacy-os-section" v-if="legacyOperatingSystems.length > 0" class="bg-white dark:bg-gray-800 rounded-lg shadow p-6">
                    <h2 class="text-2xl font-bold text-gray-900 dark:text-white mb-4">
                        <i class="fas fa-desktop text-red-600"></i> Legacy Operating Systems ({{{{ legacyOperatingSystems.length }}}})
                    </h2>
                    <div class="bg-red-50 dark:bg-red-900/20 border-l-4 border-red-500 p-4 mb-6">
                        <h3 class="font-semibold text-red-800 dark:text-red-200 mb-2">🎯 Issue & Impact</h3>
                        <p class="text-red-700 dark:text-red-300 text-sm mb-3">
                            End-of-life (EOL) operating systems no longer receive security updates from Microsoft, leaving known vulnerabilities unpatched indefinitely. Systems flagged here are either already EOL or will reach EOL within 12 months. These systems are prime targets for attackers using publicly available exploits. Legacy systems lack modern security features like Credential Guard, Windows Defender Application Control, and enhanced SMB security.
                        </p>
                        <h3 class="font-semibold text-red-800 dark:text-red-200 mb-2">⚔️ Attacker Benefit</h3>
                        <p class="text-red-700 dark:text-red-300 text-sm mb-3">
                            EOL systems provide easy entry points with known CVEs and no patches available. Legacy Windows systems lack modern credential protection - NTLM hashes stored in memory are trivial to extract with Mimikatz. These systems can't enforce modern Kerberos protections or use Virtual Secure Mode. Attackers use these as pivot points to compromise the domain, knowing the vulnerabilities won't be patched.
                        </p>
                        <h3 class="font-semibold text-red-800 dark:text-red-200 mb-2">🔓 Exploitation Method</h3>
                        <p class="text-red-700 dark:text-red-300 text-sm mb-3">
                            Tools: Metasploit (EternalBlue/MS17-010), Mimikatz, Responder, PrintNightmare exploits. Attackers scan for legacy OS versions, exploit unpatched vulnerabilities (SMBv1, Print Spooler, legacy authentication), extract credentials from memory, move laterally using pass-the-hash. Common exploits: EternalBlue (Server 2008), BlueKeep (Windows 7), ZeroLogon (Server 2008/2012), PrintNightmare (all legacy versions). Systems soon reaching EOL face increasing risk as vendors reduce patch frequency.
                        </p>
                        <h3 class="font-semibold text-red-800 dark:text-red-200 mb-2">💡 Remediation</h3>
                        <p class="text-red-700 dark:text-red-300 text-sm">
                            <strong>Priority-based migration:</strong> CRITICAL (security support ended) - immediate migration required. INFO (EOL within 12 months) - begin migration planning now. Upgrade to Windows 10/11 for workstations and Server 2019/2022/2025 for servers. If immediate migration is not possible: Isolate legacy systems via network segmentation, implement strict firewall rules, disable unnecessary services (especially SMBv1), restrict access to privileged accounts only, monitor aggressively for exploitation attempts. Document business justification for any systems that cannot be upgraded. Note: Systems with 12+ months of security support remaining are not shown here.
                        </p>
                    </div>
                    <div class="overflow-x-auto">
                        <table class="min-w-full divide-y divide-gray-200 dark:divide-gray-700">
                            <thead class="bg-gray-50 dark:bg-gray-700">
                                <tr>
                                    <th @click="sortLegacyOS('Name')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700">
                                        Computer Name <i v-if="legacyOsSortColumn === 'Name'" :class="legacyOsSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                    </th>
                                    <th @click="sortLegacyOS('Operating System')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700">
                                        Operating System <i v-if="legacyOsSortColumn === 'Operating System'" :class="legacyOsSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                    </th>
                                    <th @click="sortLegacyOS('EOL Date')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700">
                                        EOL Date <i v-if="legacyOsSortColumn === 'EOL Date'" :class="legacyOsSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                    </th>
                                    <th @click="sortLegacyOS('Days Since EOL')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700">
                                        Days Until/Since EOL <i v-if="legacyOsSortColumn === 'Days Since EOL'" :class="legacyOsSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                    </th>
                                    <th @click="sortLegacyOS('EOL Status')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700">
                                        Status <i v-if="legacyOsSortColumn === 'EOL Status'" :class="legacyOsSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                    </th>
                                    <th @click="sortLegacyOS('Logon Age (days)')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700">
                                        Last Logon <i v-if="legacyOsSortColumn === 'Logon Age (days)'" :class="legacyOsSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                    </th>
                                    <th @click="sortLegacyOS('Risk Level')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700">
                                        Risk <i v-if="legacyOsSortColumn === 'Risk Level'" :class="legacyOsSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                    </th>
                                </tr>
                            </thead>
                            <tbody class="divide-y divide-gray-200 dark:divide-gray-700">
                                <tr v-for="system in paginatedLegacyOS" :key="system.DN">
                                    <td class="px-6 py-4">
                                        <div class="font-medium">{{{{ system.Name }}}}</div>
                                        <div v-if="system.IPv4Address" class="text-xs text-gray-500 dark:text-gray-400 font-mono">{{{{ system.IPv4Address }}}}</div>
                                    </td>
                                    <td class="px-6 py-4 text-sm">
                                        <div>{{{{ system['Operating System'] }}}}</div>
                                        <div class="text-xs text-gray-500 dark:text-gray-400 mt-1">{{{{ system['OS Version'] }}}}</div>
                                    </td>
                                    <td class="px-6 py-4 text-sm">{{{{ system['EOL Date'] }}}}</td>
                                    <td class="px-6 py-4">
                                        <span v-if="system['Days Since EOL'] < 0" class="text-sm text-orange-600 dark:text-orange-400 font-semibold">
                                            {{{{ Math.abs(system['Days Since EOL']) }}}} days until EOL
                                        </span>
                                        <span v-else class="text-sm text-red-600 dark:text-red-400 font-semibold">
                                            {{{{ system['Days Since EOL'] }}}} days since EOL
                                        </span>
                                    </td>
                                    <td class="px-6 py-4">
                                        <span v-if="system['EOL Status'] === 'End-of-Life'" class="badge badge-critical">End-of-Life</span>
                                        <span v-else-if="system['EOL Status'] === 'SOON EOL'" class="badge badge-info">SOON EOL</span>
                                        <span v-else class="badge badge-medium">{{{{ system['EOL Status'] }}}}</span>
                                    </td>
                                    <td class="px-6 py-4 text-sm">
                                        <span v-if="system['Logon Age (days)']" :class="{{'text-red-600 dark:text-red-400 font-semibold': parseInt(system['Logon Age (days)']) < 30}}">
                                            {{{{ system['Logon Age (days)'] }}}} days ago
                                        </span>
                                        <span v-else class="text-gray-500 dark:text-gray-400">Never</span>
                                    </td>
                                    <td class="px-6 py-4">
                                        <span v-if="system['Risk Level'] === 'CRITICAL'" class="badge badge-critical">CRITICAL</span>
                                        <span v-else-if="system['Risk Level'] === 'HIGH'" class="badge badge-high">HIGH</span>
                                        <span v-else-if="system['Risk Level'] === 'MEDIUM'" class="badge badge-medium">MEDIUM</span>
                                        <span v-else-if="system['Risk Level'] === 'INFO'" class="badge badge-info">INFO</span>
                                        <span v-else class="badge badge-low">LOW</span>
                                    </td>
                                </tr>
                            </tbody>
                        </table>
                    </div>
                    <div v-if="legacyOperatingSystems.length > itemsPerPage" class="flex justify-between items-center py-4">
                        <div class="text-sm text-gray-500 dark:text-gray-400">
                            Showing {{{{ ((legacyOsPage - 1) * itemsPerPage) + 1 }}}} to {{{{ Math.min(legacyOsPage * itemsPerPage, legacyOperatingSystems.length) }}}} of {{{{ legacyOperatingSystems.length }}}} systems
                        </div>
                        <div class="flex gap-2">
                            <button @click="legacyOsPage = Math.max(1, legacyOsPage - 1)" :disabled="legacyOsPage === 1" 
                                    class="px-3 py-1 rounded bg-blue-600 text-white disabled:bg-gray-400">
                                <i class="fas fa-chevron-left"></i> Previous
                            </button>
                            <span class="px-3 py-1">Page {{{{ legacyOsPage }}}} of {{{{ Math.ceil(legacyOperatingSystems.length / itemsPerPage) }}}}</span>
                            <button @click="legacyOsPage = Math.min(Math.ceil(legacyOperatingSystems.length / itemsPerPage), legacyOsPage + 1)" 
                                    :disabled="legacyOsPage >= Math.ceil(legacyOperatingSystems.length / itemsPerPage)"
                                    class="px-3 py-1 rounded bg-blue-600 text-white disabled:bg-gray-400">
                                Next <i class="fas fa-chevron-right"></i>
                            </button>
                        </div>
                    </div>
                </div>

                <!-- Pre-Windows 2000 Computer Accounts -->
                <div id="pre2k-section" v-if="pre2kComputers.length > 0" class="bg-white dark:bg-gray-800 rounded-lg shadow p-6">
                    <h2 class="text-2xl font-bold text-gray-900 dark:text-white mb-4">
                        <i class="fas fa-laptop text-red-600"></i> Pre-Windows 2000 Computer Accounts ({{{{ pre2kComputers.length }}}})
                    </h2>
                    <div class="bg-red-50 dark:bg-red-900/20 border-l-4 border-red-500 p-4 mb-6">
                        <h3 class="font-semibold text-red-800 dark:text-red-200 mb-2">🎯 Issue & Impact</h3>
                        <p class="text-red-700 dark:text-red-300 text-sm mb-3">
                            These enabled computer accounts have the WORKSTATION_TRUST_ACCOUNT and PASSWD_NOTREQD flags (userAccountControl 0x1020), which is how accounts created with the "Assign this computer account as a pre-Windows 2000 computer" option look. Such accounts are given a password equal to the lowercase computer name (without the trailing $). Accounts whose password was changed since creation are not exploitable, so treat these as candidates and check the password age.
                        </p>
                        <h3 class="font-semibold text-red-800 dark:text-red-200 mb-2">⚔️ Attacker Benefit</h3>
                        <p class="text-red-700 dark:text-red-300 text-sm mb-3">
                            Any domain user can try the predictable password and authenticate as the computer account, which gives a foothold in the domain. Computer accounts are often over-privileged (for example delegation rights or AD CS enrollment), and pre-created accounts are sometimes used for staging or joining Tier-0 systems.
                        </p>
                        <h3 class="font-semibold text-red-800 dark:text-red-200 mb-2">🔓 Exploitation Method</h3>
                        <p class="text-red-700 dark:text-red-300 text-sm mb-3">
                            Tools: pre2k (Garrett Foster), NetExec (<code>nxc smb -u computers.txt -p computers.txt --no-bruteforce</code>), Impacket (getTGT.py). Authenticate as <code>NAME$</code> with the password <code>name</code> and enumerate or abuse the account's rights.
                        </p>
                        <h3 class="font-semibold text-red-800 dark:text-red-200 mb-2">💡 Remediation</h3>
                        <p class="text-red-700 dark:text-red-300 text-sm">
                            Reset the machine account password to a random value (<code>Reset-ComputerMachinePassword</code> or <code>Set-ADAccountPassword</code>) and clear the PASSWD_NOTREQD flag. Delete accounts that are unused, and avoid the pre-Windows 2000 option when pre-creating computer accounts.
                        </p>
                    </div>
                    <div class="overflow-x-auto">
                        <table class="min-w-full divide-y divide-gray-200 dark:divide-gray-700">
                            <thead class="bg-gray-50 dark:bg-gray-700">
                                <tr>
                                    <th class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase">Computer Name</th>
                                    <th class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase">Operating System</th>
                                    <th class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase">Password Age</th>
                                    <th class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase">Last Logon</th>
                                </tr>
                            </thead>
                            <tbody class="divide-y divide-gray-200 dark:divide-gray-700">
                                <tr v-for="computer in paginatedPre2k" :key="computer.UserName">
                                    <td class="px-6 py-4">
                                        <div class="font-medium">{{{{ computer.UserName }}}}</div>
                                        <div v-if="computer.DNSHostName" class="text-xs text-gray-500 dark:text-gray-400 font-mono">{{{{ computer.DNSHostName }}}}</div>
                                    </td>
                                    <td class="px-6 py-4 text-sm">{{{{ computer['Operating System'] || 'N/A' }}}}</td>
                                    <td class="px-6 py-4 text-sm">
                                        <span v-if="computer['Password Age (days)'] !== ''">{{{{ computer['Password Age (days)'] }}}} days</span>
                                        <span v-else class="text-gray-500 dark:text-gray-400">N/A</span>
                                    </td>
                                    <td class="px-6 py-4 text-sm">
                                        <span v-if="computer['Logon Age (days)'] !== ''">{{{{ computer['Logon Age (days)'] }}}} days ago</span>
                                        <span v-else class="text-gray-500 dark:text-gray-400">Never</span>
                                    </td>
                                </tr>
                            </tbody>
                        </table>
                    </div>
                    <div v-if="pre2kComputers.length > itemsPerPage" class="flex justify-between items-center py-4">
                        <div class="text-sm text-gray-500 dark:text-gray-400">
                            Showing {{{{ ((pre2kPage - 1) * itemsPerPage) + 1 }}}} to {{{{ Math.min(pre2kPage * itemsPerPage, pre2kComputers.length) }}}} of {{{{ pre2kComputers.length }}}} computers
                        </div>
                        <div class="flex gap-2">
                            <button @click="pre2kPage = Math.max(1, pre2kPage - 1)" :disabled="pre2kPage === 1"
                                    class="px-3 py-1 rounded bg-blue-600 text-white disabled:bg-gray-400">
                                <i class="fas fa-chevron-left"></i> Previous
                            </button>
                            <span class="px-3 py-1">Page {{{{ pre2kPage }}}} of {{{{ Math.ceil(pre2kComputers.length / itemsPerPage) }}}}</span>
                            <button @click="pre2kPage = Math.min(Math.ceil(pre2kComputers.length / itemsPerPage), pre2kPage + 1)"
                                    :disabled="pre2kPage >= Math.ceil(pre2kComputers.length / itemsPerPage)"
                                    class="px-3 py-1 rounded bg-blue-600 text-white disabled:bg-gray-400">
                                Next <i class="fas fa-chevron-right"></i>
                            </button>
                        </div>
                    </div>
                </div>

                <!-- Password Policy Analysis -->
                <div id="password-policy-section" v-if="passwordPolicy.length > 0" class="bg-white dark:bg-gray-800 rounded-lg shadow p-6">
                    <h2 class="text-2xl font-bold text-gray-900 dark:text-white mb-4">
                        <i class="fas fa-key text-yellow-600"></i> Password Policy Analysis
                    </h2>
                    <div class="bg-orange-50 dark:bg-orange-900/20 border-l-4 border-orange-500 p-4 mb-6">
                        <h3 class="font-semibold text-orange-800 dark:text-orange-200 mb-2">🎯 Issue & Impact</h3>
                        <p class="text-orange-700 dark:text-orange-300 text-sm mb-3">
                            Weak password policies allow attackers to compromise accounts through brute-force attacks, password guessing, and credential stuffing. Inadequate complexity requirements, long password ages, and weak lockout policies create exploitable vulnerabilities.
                        </p>
                        <h3 class="font-semibold text-orange-800 dark:text-orange-200 mb-2">⚔️ Attacker Benefit</h3>
                        <p class="text-orange-700 dark:text-orange-300 text-sm mb-3">
                            Weak policies enable password spraying attacks, where attackers try common passwords against many accounts. Long password ages mean compromised passwords remain valid indefinitely. Weak lockout thresholds allow unlimited brute-force attempts.
                        </p>
                        <h3 class="font-semibold text-orange-800 dark:text-orange-200 mb-2">🔓 Exploitation Method</h3>
                        <p class="text-orange-700 dark:text-orange-300 text-sm mb-3">
                            Tools: Hydra, Medusa, CrackMapExec. Attackers enumerate users, spray common passwords, escalate with compromised credentials. No complexity = simple passwords work.
                        </p>
                        <h3 class="font-semibold text-orange-800 dark:text-orange-200 mb-2">💡 Remediation</h3>
                        <p class="text-orange-700 dark:text-orange-300 text-sm">
                            <strong>Implement CIS-compliant password policy:</strong> Minimum 14 characters, maximum age 365 days (90 for privileged accounts), password history 24, lockout threshold 5 attempts, lockout duration 15 minutes. Enable password complexity requirements. Consider passphrase policy over traditional complexity. Implement Fine-Grained Password Policies (FGPP) for privileged accounts with stricter requirements.
                        </p>
                    </div>
                    <div class="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
                        <div v-for="policy in passwordPolicy" :key="policy.Policy"
                             class="border rounded-lg p-4"
                             :class="getCISComplianceClass(policy)">
                            <div class="text-sm text-gray-600 dark:text-gray-300 mb-2">{{{{ policy.Policy }}}}</div>
                            <div class="text-xl font-bold text-gray-900 dark:text-white mb-1">{{{{ policy['Current Value'] }}}}</div>
                            <div class="text-xs text-gray-500 dark:text-gray-400">
                                <span v-if="policy['CIS Benchmark 2024-25'] && policy['CIS Benchmark 2024-25'] !== 'N/A' && policy['CIS Benchmark 2024-25'] !== '-'">
                                    CIS: {{{{ policy['CIS Benchmark 2024-25'] }}}}
                                </span>
                                <span v-else class="text-gray-400">No CIS benchmark</span>
                            </div>
                        </div>
                    </div>
                </div>
            </div>


            <!-- ADCS Templates Tab -->
            <div v-if="activeTab === 'adcs'" class="space-y-6">
                <div id="adcs-templates-table" class="bg-white dark:bg-gray-800 rounded-lg shadow p-6">
                    <h2 class="text-2xl font-bold text-gray-900 dark:text-white mb-4">
                        <i class="fas fa-certificate text-orange-600"></i> Certificate Templates (ADCS)
                    </h2>
                    <p class="text-gray-600 dark:text-gray-400 mb-4">
                        Active Directory Certificate Services templates and their security posture.
                    </p>
                                        <div class="flex justify-between items-center mb-6">
                        <div class="flex gap-4">
                            <select v-model="certTemplateFilter" 
                                    class="px-4 py-2 border border-gray-300 dark:border-gray-600 rounded-lg dark:bg-gray-700 dark:text-white">
                                <option value="all">All Templates</option>
                                <option value="vulnerable">ESC Vulnerable Only</option>
                                <option value="non-vulnerable">Non-Vulnerable Only</option>
                            </select>
                            <select v-model="certTemplateRiskFilter" 
                                    class="px-4 py-2 border border-gray-300 dark:border-gray-600 rounded-lg dark:bg-gray-700 dark:text-white">
                                <option value="risk-gt-none">At Risk (> None)</option>
                                <option value="all">All Risk Levels</option>
                                <option value="CRITICAL">Critical Only</option>
                                <option value="HIGH">High Only</option>
                                <option value="MEDIUM">Medium Only</option>
                                <option value="LOW">Low Only</option>
                            </select>
                        </div>
                    </div>
                    <div class="table-container">
                        <table class="min-w-full divide-y divide-gray-200 dark:divide-gray-700">
                            <thead>
                                <tr>
                                    <th @click="sortCertTemplates('Template Name')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700">
                                        Template Name
                                        <i v-if="certTemplateSortColumn === 'Template Name'" :class="certTemplateSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                        <i v-else class="fas fa-sort ml-1 opacity-30"></i>
                                    </th>
                                    <th @click="sortCertTemplates('Enabled')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700">
                                        Enabled
                                        <i v-if="certTemplateSortColumn === 'Enabled'" :class="certTemplateSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                        <i v-else class="fas fa-sort ml-1 opacity-30"></i>
                                    </th>
                                    <th @click="sortCertTemplates('Risk Factors')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700">
                                        Risk Factors
                                        <i v-if="certTemplateSortColumn === 'Risk Factors'" :class="certTemplateSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                        <i v-else class="fas fa-sort ml-1 opacity-30"></i>
                                    </th>
                                    <th @click="sortCertTemplates('Risk Level')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700">
                                        Risk Level
                                        <i v-if="certTemplateSortColumn === 'Risk Level'" :class="certTemplateSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                        <i v-else class="fas fa-sort ml-1 opacity-30"></i>
                                    </th>
                                    <th @click="sortCertTemplates('ESC Vulnerabilities')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700">
                                        ESC Vulnerabilities
                                        <i v-if="certTemplateSortColumn === 'ESC Vulnerabilities'" :class="certTemplateSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                        <i v-else class="fas fa-sort ml-1 opacity-30"></i>
                                    </th>
                                    <th @click="sortCertTemplates('Enrollment Rights')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700">
                                        Enrollment Rights
                                        <i v-if="certTemplateSortColumn === 'Enrollment Rights'" :class="certTemplateSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                        <i v-else class="fas fa-sort ml-1 opacity-30"></i>
                                    </th>
                                    <th @click="sortCertTemplates('Requires Manager Approval')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700">
                                        Manager Approval
                                        <i v-if="certTemplateSortColumn === 'Requires Manager Approval'" :class="certTemplateSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                        <i v-else class="fas fa-sort ml-1 opacity-30"></i>
                                    </th>
                                </tr>
                            </thead>
                            <tbody class="divide-y divide-gray-200 dark:divide-gray-700">
                                <tr v-for="template in paginatedCertTemplates" :key="template['Template Name']">
                                    <td class="px-6 py-4 whitespace-nowrap font-medium">{{{{ template['Template Name'] }}}}</td>
                                    <td class="px-6 py-4">
                                        <span v-if="template['Enabled'] === true || template['Enabled'] === 'True'" class="badge badge-info">Yes</span>
                                        <span v-else-if="template['Enabled'] === false || template['Enabled'] === 'False'" class="badge badge-none">No</span>
                                        <span v-else class="badge badge-medium">Unknown</span>
                                    </td>
                                    <td class="px-6 py-4 text-sm">{{{{ template['Risk Factors'] !== 'None' ? template['Risk Factors'] : '-' }}}}</td>
                                    <td class="px-6 py-4">
                                        <span v-if="template['Risk Level'] === 'CRITICAL'" class="badge badge-critical">CRITICAL</span>
                                        <span v-else-if="template['Risk Level'] === 'HIGH'" class="badge badge-high">HIGH</span>
                                        <span v-else-if="template['Risk Level'] && (template['Risk Level'] === 'MEDIUM' || template['Risk Level'] === 'Medium')" class="badge badge-medium">MEDIUM</span>
                                        <span v-else-if="template['Risk Level'] && (template['Risk Level'] === 'LOW' || template['Risk Level'] === 'Low')" class="badge badge-low">LOW</span>
                                        <span v-else class="badge badge-none">None</span>
                                    </td>
                                    <td class="px-6 py-4 text-sm">{{{{ template['ESC Vulnerabilities'] || 'None' }}}}</td>
                                    <td class="px-6 py-4 text-sm">{{{{ template['Enrollment Rights'] || 'N/A' }}}}</td>
                                    <td class="px-6 py-4">
                                        <span v-if="template['Requires Manager Approval'] === true || template['Requires Manager Approval'] === 'True'" class="badge badge-low">Yes</span>
                                        <span v-else class="badge badge-high">No</span>
                                    </td>
                                </tr>
                            </tbody>
                        </table>
                    </div>
                    <div v-if="filteredCertTemplates.length > itemsPerPage" class="flex justify-between items-center py-4">
                        <div class="text-sm text-gray-500 dark:text-gray-400">
                            Showing {{{{ ((certTemplatePage - 1) * itemsPerPage) + 1 }}}} to {{{{ Math.min(certTemplatePage * itemsPerPage, filteredCertTemplates.length) }}}} of {{{{ filteredCertTemplates.length }}}} templates
                        </div>
                        <div class="flex gap-2">
                            <button @click="certTemplatePage = Math.max(1, certTemplatePage - 1)" :disabled="certTemplatePage === 1" 
                                    class="px-3 py-1 rounded bg-blue-600 text-white disabled:bg-gray-400">
                                <i class="fas fa-chevron-left"></i> Previous
                            </button>
                            <span class="px-3 py-1">Page {{{{ certTemplatePage }}}} of {{{{ Math.ceil(filteredCertTemplates.length / itemsPerPage) }}}}</span>
                            <button @click="certTemplatePage = Math.min(Math.ceil(filteredCertTemplates.length / itemsPerPage), certTemplatePage + 1)" 
                                    :disabled="certTemplatePage >= Math.ceil(filteredCertTemplates.length / itemsPerPage)"
                                    class="px-3 py-1 rounded bg-blue-600 text-white disabled:bg-gray-400">
                                Next <i class="fas fa-chevron-right"></i>
                            </button>
                        </div>
                    </div>
                </div>
            </div>

            <!-- Users Tab -->
            <div v-if="activeTab === 'users'" class="space-y-6">
                <div class="bg-white dark:bg-gray-800 rounded-lg shadow p-6">
                    <div class="flex justify-between items-center mb-6">
                        <h2 class="text-2xl font-bold text-gray-900 dark:text-white">
                            <i class="fas fa-users"></i> User Accounts
                        </h2>
                        <div class="flex gap-4">
                            <input v-model="userSearch" 
                                   type="text" 
                                   placeholder="Search users..."
                                   class="search-input px-4 py-2 border border-gray-300 dark:border-gray-600 rounded-lg dark:bg-gray-700 dark:text-white">
                            <select v-model="userFilter" 
                                    class="px-4 py-2 border border-gray-300 dark:border-gray-600 rounded-lg dark:bg-gray-700 dark:text-white">
                                <option value="all">All Users</option>
                                <option value="enabled">Enabled Only</option>
                                <option value="disabled">Disabled Only</option>
                                <option value="never_expires">Password Never Expires</option>
                                <option value="must_change">Must Change Password</option>
                                <option value="privileged">Privileged</option>
                                <option value="dormant">Dormant (90+ days)</option>
                                <option value="cannot_change">Cannot Change Password</option>
                                <option value="never_logged">Never Logged In</option>
                            </select>
                        </div>
                    </div>

                    <!-- User Stats -->
                    <div class="grid grid-cols-2 md:grid-cols-4 gap-4 mb-6">
                        <div @click="userFilter = 'enabled'" class="bg-blue-50 dark:bg-blue-900/20 rounded p-4 text-center cursor-pointer hover:shadow-lg transition-shadow">
                            <div class="text-2xl font-bold text-blue-600">{{{{ enabledUsers.length }}}}</div>
                            <div class="text-sm text-gray-600 dark:text-gray-400">Enabled</div>
                        </div>
                        <div @click="userFilter = 'disabled'" class="bg-gray-50 dark:bg-gray-700 rounded p-4 text-center cursor-pointer hover:shadow-lg transition-shadow">
                            <div class="text-2xl font-bold text-gray-600">{{{{ users.length - enabledUsers.length }}}}</div>
                            <div class="text-sm text-gray-600 dark:text-gray-400">Disabled</div>
                        </div>
                        <div @click="userFilter = 'never_expires'" class="bg-yellow-50 dark:bg-yellow-900/20 rounded p-4 text-center cursor-pointer hover:shadow-lg transition-shadow">
                            <div class="text-2xl font-bold text-yellow-600">{{{{ passwordNeverExpires.length }}}}</div>
                            <div class="text-sm text-gray-600 dark:text-gray-400">Never Expires</div>
                        </div>
                        <div @click="userFilter = 'must_change'" class="bg-red-50 dark:bg-red-900/20 rounded p-4 text-center cursor-pointer hover:shadow-lg transition-shadow">
                            <div class="text-2xl font-bold text-red-600">{{{{ mustChangePassword.length }}}}</div>
                            <div class="text-sm text-gray-600 dark:text-gray-400">Must Change Pwd</div>
                        </div>
                        <div @click="userFilter = 'cannot_change'" class="bg-orange-50 dark:bg-orange-900/20 rounded p-4 text-center cursor-pointer hover:shadow-lg transition-shadow">
                            <div class="text-2xl font-bold text-orange-600">{{{{ cannotChangePassword.length }}}}</div>
                            <div class="text-sm text-gray-600 dark:text-gray-400">Cannot Change Pwd</div>
                        </div>
                        <div @click="userFilter = 'never_logged'" class="bg-purple-50 dark:bg-purple-900/20 rounded p-4 text-center cursor-pointer hover:shadow-lg transition-shadow">
                            <div class="text-2xl font-bold text-purple-600">{{{{ neverLoggedIn.length }}}}</div>
                            <div class="text-sm text-gray-600 dark:text-gray-400">Never Logged In</div>
                        </div>
                    </div>

                    <!-- Users Table -->
                    <div class="table-container">
                        <table class="min-w-full divide-y divide-gray-200 dark:divide-gray-700">
                            <thead>
                                <tr>
                                    <th @click="sortUsers('SAMAccountName')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700">
                                        User
                                        <i v-if="userSortColumn === 'SAMAccountName'" :class="userSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                        <i v-else class="fas fa-sort ml-1 opacity-30"></i>
                                    </th>
                                    <th @click="sortUsers('Name')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700">
                                        Name
                                        <i v-if="userSortColumn === 'Name'" :class="userSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                        <i v-else class="fas fa-sort ml-1 opacity-30"></i>
                                    </th>
                                    <th @click="sortUsers('Enabled')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700">
                                        Status
                                        <i v-if="userSortColumn === 'Enabled'" :class="userSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                        <i v-else class="fas fa-sort ml-1 opacity-30"></i>
                                    </th>
                                    <th @click="sortUsers('Password Age (days)')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700">
                                        Pwd Age
                                        <i v-if="userSortColumn === 'Password Age (days)'" :class="userSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                        <i v-else class="fas fa-sort ml-1 opacity-30"></i>
                                    </th>
                                    <th class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase">Flags</th>
                                </tr>
                            </thead>
                            <tbody class="divide-y divide-gray-200 dark:divide-gray-700">
                                <tr v-for="user in paginatedUsers" :key="user.UserName">
                                    <td class="px-6 py-4 whitespace-nowrap font-medium">
                                        {{{{ user.UserName }}}}
                                    </td>
                                    <td class="px-6 py-4">{{{{ user.Name }}}}</td>
                                    <td class="px-6 py-4">
                                        <span :class="(user.Enabled === 'True' || user.Enabled === 'TRUE') ? 'badge badge-low' : 'badge badge-none'">
                                            {{{{ (user.Enabled === 'True' || user.Enabled === 'TRUE') ? 'Enabled' : 'Disabled' }}}}
                                        </span>
                                    </td>
                                    <td class="px-6 py-4">{{{{ user['Password Age (days)'] || 'N/A' }}}}</td>
                                    <td class="px-6 py-4">
                                        <div class="flex flex-wrap gap-1 text-xs">
                                            <span v-if="user.PasswordNeverExpires === 'True' || user.PasswordNeverExpires === 'TRUE' || user['Password Never Expires'] === 'True' || user['Password Never Expires'] === 'TRUE'" class="badge badge-amber">Never Expires</span>
                                            <span v-if="user.PasswordExpired === 'True' || user.PasswordExpired === 'TRUE'" class="badge badge-critical">Expired</span>
                                            <span v-if="user['Dormant (> 90 days)'] === 'True' || user['Dormant (> 90 days)'] === 'TRUE'" class="badge badge-purple">Dormant</span>
                                            <span v-if="user['Must Change Password at Logon'] === 'True' || user['Must Change Password at Logon'] === 'TRUE'" class="badge badge-pink">Must Change Pwd</span>
                                            <span v-if="user['Cannot Change Password'] === 'True' || user['Cannot Change Password'] === 'TRUE'" class="badge badge-cyan">Cannot Change</span>
                                            <span v-if="user['Never Logged in'] === 'True' || user['Never Logged in'] === 'TRUE'" class="badge badge-indigo">Never Logged</span>
                                            <span v-if="user.AdminCount === '1'" class="badge badge-high">Admin</span>
                                        </div>
                                    </td>
                                </tr>
                            </tbody>
                        </table>
                        
                        <!-- Pagination for Users -->
                        <div v-if="Math.ceil(filteredUsers.length / itemsPerPage) > 1" class="flex items-center justify-between bg-gray-50 dark:bg-gray-700 px-4 py-3 mt-4 rounded-lg">
                            <div class="flex-1 flex justify-between sm:hidden">
                                <button @click="userPage = Math.max(1, userPage - 1)" :disabled="userPage === 1" class="pagination-btn">Previous</button>
                                <span class="text-sm text-gray-700 dark:text-gray-300">Page {{{{ userPage }}}} of {{{{ Math.ceil(filteredUsers.length / itemsPerPage) }}}}</span>
                                <button @click="userPage = Math.min(Math.ceil(filteredUsers.length / itemsPerPage), userPage + 1)" :disabled="userPage === Math.ceil(filteredUsers.length / itemsPerPage)" class="pagination-btn">Next</button>
                            </div>
                            <div class="hidden sm:flex-1 sm:flex sm:items-center sm:justify-between">
                                <div>
                                    <p class="text-sm text-gray-700 dark:text-gray-300">
                                        Showing <span class="font-medium">{{{{ (userPage - 1) * itemsPerPage + 1 }}}}</span> to <span class="font-medium">{{{{ Math.min(userPage * itemsPerPage, filteredUsers.length) }}}}</span> of <span class="font-medium">{{{{ filteredUsers.length }}}}</span> users
                                    </p>
                                </div>
                                <div class="flex gap-2">
                                    <button @click="userPage = Math.max(1, userPage - 1)" :disabled="userPage === 1" class="pagination-btn">
                                        <i class="fas fa-chevron-left"></i> Previous
                                    </button>
                                    <span class="px-3 py-2 text-sm text-gray-700 dark:text-gray-300">
                                        Page {{{{ userPage }}}} of {{{{ Math.ceil(filteredUsers.length / itemsPerPage) }}}}
                                    </span>
                                    <button @click="userPage = Math.min(Math.ceil(filteredUsers.length / itemsPerPage), userPage + 1)" :disabled="userPage === Math.ceil(filteredUsers.length / itemsPerPage)" class="pagination-btn">
                                        Next <i class="fas fa-chevron-right"></i>
                                    </button>
                                </div>
                            </div>
                        </div>
                    </div>
                </div>
            </div>

            <!-- Computers Tab -->
            <div v-if="activeTab === 'computers'" class="space-y-6">
                <div class="bg-white dark:bg-gray-800 rounded-lg shadow p-6">
                    <div class="flex justify-between items-center mb-6">
                        <h2 class="text-2xl font-bold text-gray-900 dark:text-white">
                            <i class="fas fa-desktop"></i> Computer Accounts
                        </h2>
                        <div class="flex gap-4">
                            <input v-model="computerSearch" 
                                   type="text" 
                                   placeholder="Search computers..."
                                   class="search-input px-4 py-2 border border-gray-300 dark:border-gray-600 rounded-lg dark:bg-gray-700 dark:text-white">
                            <select v-model="computerFilter" 
                                    class="px-4 py-2 border border-gray-300 dark:border-gray-600 rounded-lg dark:bg-gray-700 dark:text-white">
                                <option value="all">All Computers</option>
                                <option value="enabled">Enabled Only</option>
                                <option value="disabled">Disabled Only</option>
                                <option value="servers">Servers</option>
                                <option value="workstations">Workstations</option>
                                <option value="dormant">Dormant (90+ days)</option>
                                <option value="old_password">Old Password (180+ days)</option>
                                <option value="delegated">Delegation Enabled</option>
                            </select>
                        </div>
                    </div>

                    <!-- Computer Stats -->
                    <div class="grid grid-cols-2 md:grid-cols-4 gap-4 mb-6">
                        <div @click="computerFilter = 'enabled'" class="bg-blue-50 dark:bg-blue-900/20 rounded p-4 text-center cursor-pointer hover:shadow-lg transition-shadow">
                            <div class="text-2xl font-bold text-blue-600">{{{{ enabledComputers.length }}}}</div>
                            <div class="text-sm text-gray-600 dark:text-gray-400">Enabled</div>
                        </div>
                        <div @click="computerFilter = 'disabled'" class="bg-gray-50 dark:bg-gray-700 rounded p-4 text-center cursor-pointer hover:shadow-lg transition-shadow">
                            <div class="text-2xl font-bold text-gray-600">{{{{ disabledComputers.length }}}}</div>
                            <div class="text-sm text-gray-600 dark:text-gray-400">Disabled</div>
                        </div>
                        <div @click="computerFilter = 'servers'" class="bg-green-50 dark:bg-green-900/20 rounded p-4 text-center cursor-pointer hover:shadow-lg transition-shadow">
                            <div class="text-2xl font-bold text-green-600">{{{{ computerServers.length }}}}</div>
                            <div class="text-sm text-gray-600 dark:text-gray-400">Servers</div>
                        </div>
                        <div @click="computerFilter = 'workstations'" class="bg-purple-50 dark:bg-purple-900/20 rounded p-4 text-center cursor-pointer hover:shadow-lg transition-shadow">
                            <div class="text-2xl font-bold text-purple-600">{{{{ computerWorkstations.length }}}}</div>
                            <div class="text-sm text-gray-600 dark:text-gray-400">Workstations</div>
                        </div>
                        <div @click="computerFilter = 'dormant'" class="bg-orange-50 dark:bg-orange-900/20 rounded p-4 text-center cursor-pointer hover:shadow-lg transition-shadow">
                            <div class="text-2xl font-bold text-orange-600">{{{{ dormantComputers.length }}}}</div>
                            <div class="text-sm text-gray-600 dark:text-gray-400">Dormant (90+ days)</div>
                        </div>
                        <div @click="computerFilter = 'old_password'" class="bg-red-50 dark:bg-red-900/20 rounded p-4 text-center cursor-pointer hover:shadow-lg transition-shadow">
                            <div class="text-2xl font-bold text-red-600">{{{{ oldPasswordComputers.length }}}}</div>
                            <div class="text-sm text-gray-600 dark:text-gray-400">Old Password (180+ days)</div>
                        </div>
                        <div @click="computerFilter = 'delegated'" class="bg-yellow-50 dark:bg-yellow-900/20 rounded p-4 text-center cursor-pointer hover:shadow-lg transition-shadow">
                            <div class="text-2xl font-bold text-yellow-600">{{{{ delegatedComputers.length }}}}</div>
                            <div class="text-sm text-gray-600 dark:text-gray-400">Delegation Enabled</div>
                        </div>
                    </div>

                    <!-- Computers Table -->
                    <div class="table-container">
                        <table class="min-w-full divide-y divide-gray-200 dark:divide-gray-700">
                            <thead>
                                <tr>
                                    <th @click="sortComputers('Name')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700">
                                        Computer
                                        <i v-if="computerSortColumn === 'Name'" :class="computerSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                        <i v-else class="fas fa-sort ml-1 opacity-30"></i>
                                    </th>
                                    <th @click="sortComputers('DNSHostName')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700">
                                        DNS Hostname
                                        <i v-if="computerSortColumn === 'DNSHostName'" :class="computerSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                        <i v-else class="fas fa-sort ml-1 opacity-30"></i>
                                    </th>
                                    <th @click="sortComputers('IPv4Address')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700">
                                        IPv4
                                        <i v-if="computerSortColumn === 'IPv4Address'" :class="computerSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                        <i v-else class="fas fa-sort ml-1 opacity-30"></i>
                                    </th>
                                    <th @click="sortComputers('Operating System')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700">
                                        OS
                                        <i v-if="computerSortColumn === 'Operating System'" :class="computerSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                        <i v-else class="fas fa-sort ml-1 opacity-30"></i>
                                    </th>
                                    <th @click="sortComputers('Enabled')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700">
                                        Status
                                        <i v-if="computerSortColumn === 'Enabled'" :class="computerSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                        <i v-else class="fas fa-sort ml-1 opacity-30"></i>
                                    </th>
                                    <th @click="sortComputers('Password Age (days)')" class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700">
                                        Pwd Age
                                        <i v-if="computerSortColumn === 'Password Age (days)'" :class="computerSortDirection === 'asc' ? 'fas fa-sort-up' : 'fas fa-sort-down'" class="ml-1"></i>
                                        <i v-else class="fas fa-sort ml-1 opacity-30"></i>
                                    </th>
                                    <th class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase">Flags</th>
                                </tr>
                            </thead>
                            <tbody class="divide-y divide-gray-200 dark:divide-gray-700">
                                <tr v-for="computer in paginatedComputers" :key="computer.Name">
                                    <td class="px-6 py-4 whitespace-nowrap font-medium">{{{{ computer.Name }}}}</td>
                                    <td class="px-6 py-4 text-sm">{{{{ computer.DNSHostName || '-' }}}}</td>
                                    <td class="px-6 py-4 text-sm">{{{{ computer.IPv4Address || '-' }}}}</td>
                                    <td class="px-6 py-4 text-sm">{{{{ computer['Operating System'] || '-' }}}}</td>
                                    <td class="px-6 py-4">
                                        <span :class="(computer.Enabled === 'True' || computer.Enabled === 'TRUE') ? 'badge badge-low' : 'badge badge-none'">
                                            {{{{ (computer.Enabled === 'True' || computer.Enabled === 'TRUE') ? 'Enabled' : 'Disabled' }}}}
                                        </span>
                                    </td>
                                    <td class="px-6 py-4">{{{{ computer['Password Age (days)'] || 'N/A' }}}}</td>
                                    <td class="px-6 py-4">
                                        <div class="flex flex-wrap gap-1 text-xs">
                                            <span v-if="computer['Dormant (> 90 days)'] === 'True' || computer['Dormant (> 90 days)'] === 'TRUE'" class="badge badge-purple">Dormant</span>
                                            <span v-if="computer['Password Age (> 180 days)'] === 'True' || computer['Password Age (> 180 days)'] === 'TRUE'" class="badge badge-amber">Old Password</span>
                                            <span v-if="computer['Delegation Type'] && computer['Delegation Type'] !== '' && computer['Delegation Type'] !== 'None'" class="badge badge-critical">{{{{ computer['Delegation Type'] }}}}</span>
                                            <span v-if="computer['Primary Group ID'] === '516'" class="badge badge-high">Domain Controller</span>
                                        </div>
                                    </td>
                                </tr>
                            </tbody>
                        </table>
                    </div>
                    
                    <!-- Pagination for Computers -->
                    <div v-if="Math.ceil(filteredComputers.length / itemsPerPage) > 1" class="flex items-center justify-between bg-gray-50 dark:bg-gray-700 px-4 py-3 mt-4 rounded-lg">
                        <div class="flex-1 flex justify-between sm:hidden">
                            <button @click="computerPage = Math.max(1, computerPage - 1)" :disabled="computerPage === 1" class="pagination-btn">Previous</button>
                            <span class="text-sm text-gray-700 dark:text-gray-300">Page {{{{ computerPage }}}} of {{{{ Math.ceil(filteredComputers.length / itemsPerPage) }}}}</span>
                            <button @click="computerPage = Math.min(Math.ceil(filteredComputers.length / itemsPerPage), computerPage + 1)" :disabled="computerPage === Math.ceil(filteredComputers.length / itemsPerPage)" class="pagination-btn">Next</button>
                        </div>
                        <div class="hidden sm:flex-1 sm:flex sm:items-center sm:justify-between">
                            <div>
                                <p class="text-sm text-gray-700 dark:text-gray-300">
                                    Showing <span class="font-medium">{{{{ (computerPage - 1) * itemsPerPage + 1 }}}}</span> to <span class="font-medium">{{{{ Math.min(computerPage * itemsPerPage, filteredComputers.length) }}}}</span> of <span class="font-medium">{{{{ filteredComputers.length }}}}</span> computers
                                </p>
                            </div>
                            <div class="flex gap-2">
                                <button @click="computerPage = Math.max(1, computerPage - 1)" :disabled="computerPage === 1" class="pagination-btn">
                                    <i class="fas fa-chevron-left"></i> Previous
                                </button>
                                <span class="px-3 py-2 text-sm text-gray-700 dark:text-gray-300">
                                    Page {{{{ computerPage }}}} of {{{{ Math.ceil(filteredComputers.length / itemsPerPage) }}}}
                                </span>
                                <button @click="computerPage = Math.min(Math.ceil(filteredComputers.length / itemsPerPage), computerPage + 1)" :disabled="computerPage === Math.ceil(filteredComputers.length / itemsPerPage)" class="pagination-btn">
                                    Next <i class="fas fa-chevron-right"></i>
                                </button>
                            </div>
                        </div>
                    </div>
                </div>
            </div>

        </main>

        <!-- Footer -->
        <footer class="bg-white dark:bg-gray-800 border-t border-gray-200 dark:border-gray-700 mt-12">
            <div class="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-6 text-center text-gray-500 dark:text-gray-400">
                <p>PyADRecon Dashboard | Generated with ❤️ by <a href="https://github.com/l4rm4nd" class="tool-link" target="_blank">LRVT</a></p>
            </div>
        </footer>
    </div>

    <script>
        try {{
            const {{ createApp }} = Vue;
            
            // Embedded data
            const csvData = {data_json};
            
            createApp({{
            data() {{
                return {{
                    darkMode: true,
                    activeTab: 'overview',
                    activeView: 'all',
                    userPage: 1,
                    computerPage: 1,
                    certTemplatePage: 1,
                    kerberoastPage: 1,
                    asrepPage: 1,
                    lapsPage: 1,
                    vulnCertTemplatePage: 1,
                    cleartextPage: 1,
                    itemsPerPage: 10,
                    certTemplateFilter: 'all',
                    certTemplateRiskFilter: 'risk-gt-none',
                    userSearch: '',
                    computerSearch: '',
                    userFilter: 'all',
                    computerFilter: 'all',
                    certTemplateSortColumn: null,
                    certTemplateSortDirection: 'asc',
                    vulnCertTemplateSortColumn: null,
                    vulnCertTemplateSortDirection: 'asc',
                    kerberoastSortColumn: null,
                    kerberoastSortDirection: 'asc',
                    asrepSortColumn: null,
                    asrepSortDirection: 'asc',
                    cleartextSortColumn: null,
                    cleartextSortDirection: 'asc',
                    lapsSortColumn: null,
                    lapsSortDirection: 'asc',
                    userSortColumn: null,
                    userSortDirection: 'asc',
                    computerSortColumn: null,
                    computerSortDirection: 'asc',
                    protectedGroupsSortColumn: null,
                    protectedGroupsSortDirection: 'asc',
                    protectedGroupsCurrentPage: 1,
                    protectedGroupsPerPage: 50,
                    showProtectedGroupsType: 'users', // 'users', 'groups', 'all'
                    delegationSortColumn: null,
                    delegationSortDirection: 'asc',
                    sidHistorySortColumn: null,
                    sidHistorySortDirection: 'asc',
                    foreignPrincipalsSortColumn: null,
                    foreignPrincipalsSortDirection: 'asc',
                    gmsaVulnSortColumn: null,
                    gmsaVulnSortDirection: 'asc',
                    legacyOsSortColumn: null,
                    legacyOsSortDirection: 'asc',
                    legacyOsPage: 1,
                    pre2kPage: 1,
                    unconstrainedDelegationPage: 1,
                    constrainedDelegationPage: 1,
                    sidHistoryPage: 1,
                    foreignPrincipalsPage: 1,
                    gmsaVulnPage: 1,
                    tabs: [
                        {{ id: 'overview', label: 'Overview', icon: 'fas fa-home', count: null }},
                        {{ id: 'findings', label: 'Security Findings', icon: 'fas fa-bug', count: null }},
                        {{ id: 'users', label: 'Users', icon: 'fas fa-users', count: null }},
                        {{ id: 'computers', label: 'Computers', icon: 'fas fa-desktop', count: null }},
                        {{ id: 'adcs', label: 'ADCS Templates', icon: 'fas fa-certificate', count: null }}
                    ]
                }}
            }},
            computed: {{
                users() {{
                    return csvData.Users || [];
                }},
                computers() {{
                    return csvData.Computers || [];
                }},
                certTemplates() {{
                    return csvData.CertificateTemplates || [];
                }},
                
                vulnerableCertTemplates() {{
                    let filtered = this.certTemplates.filter(t => t['ESC Vulnerabilities'] && t['ESC Vulnerabilities'] !== 'None' && t['ESC Vulnerabilities'].trim() !== '');
                    
                    // Apply sorting
                    if (this.vulnCertTemplateSortColumn) {{
                        const direction = this.vulnCertTemplateSortDirection === 'asc' ? 1 : -1;
                        const column = this.vulnCertTemplateSortColumn;
                        
                        filtered.sort((a, b) => {{
                            // Special handling for Risk Level
                            if (column === 'Risk Level') {{
                                const riskPriority = {{
                                    'CRITICAL': 0,
                                    'HIGH': 1,
                                    'MEDIUM': 2,
                                    'Medium': 2,
                                    'LOW': 3,
                                    'Low': 3,
                                    'None': 4
                                }};
                                const aPriority = riskPriority[a[column]] ?? 999;
                                const bPriority = riskPriority[b[column]] ?? 999;
                                return (aPriority - bPriority) * direction;
                            }}
                            
                            // Normal string comparison
                            const aValue = (a[column] || '').toString().toLowerCase();
                            const bValue = (b[column] || '').toString().toLowerCase();
                            
                            if (aValue < bValue) return -1 * direction;
                            if (aValue > bValue) return 1 * direction;
                            return 0;
                        }});
                    }}
                    
                    return filtered;
                }},
                kerberoastable() {{
                    return csvData.Kerberoastable || [];
                }},
                asreproastable() {{
                    return csvData.ASREPRoastable || [];
                }},
                trusts() {{
                    return csvData.Trusts || [];
                }},
                domain() {{
                    return csvData.Domain || [];
                }},
                domainControllers() {{
                    return csvData.DomainControllers || [];
                }},
                groups() {{
                    return csvData.Groups || [];
                }},
                groupMembers() {{
                    return csvData.GroupMembers || [];
                }},
                laps() {{
                    return csvData.LAPS || [];
                }},
                passwordPolicy() {{
                    return csvData.PasswordPolicy || [];
                }},
                failedCISControls() {{
                    let failedCount = 0;
                    this.passwordPolicy.forEach(policy => {{
                        if (this.checkCISCompliance(policy) === 'fail') {{
                            failedCount++;
                        }}
                    }});
                    return failedCount;
                }},
                gmsa() {{
                    return csvData.gMSA || [];
                }},
                gpos() {{
                    return csvData.GPOs || [];
                }},
                certificateAuthorities() {{
                    return csvData.CertificateAuthorities || [];
                }},
                printers() {{
                    return csvData.Printers || [];
                }},
                ous() {{
                    return csvData.OUs || [];
                }},
                sites() {{
                    return csvData.Sites || [];
                }},
                subnets() {{
                    return csvData.Subnets || [];
                }},
                fineGrainedPasswordPolicy() {{
                    return csvData.FineGrainedPasswordPolicy || [];
                }},
                forest() {{
                    return csvData.Forest || [];
                }},
                krbtgt() {{
                    return csvData.krbtgt || [];
                }},
                protectedGroups() {{
                    return csvData.adminCount || [];
                }},
                
                aboutInfo() {{
                    const about = csvData.AboutPyADRecon || [];
                    if (about.length === 0) return {{ version: '', user: '', computer: '', domain: '', github: '' }};
                    
                    const versionRow = about.find(r => r.Category === 'PyADRecon-ADWS Version');
                    const userRow = about.find(r => r.Category === 'Executed By');
                    const computerRow = about.find(r => r.Category === 'Executed From');
                    const domainRow = about.find(r => r.Category === 'Target Domain');
                    const githubRow = about.find(r => r.Category === 'GitHub Repository');
                    
                    return {{
                        version: versionRow ? versionRow.Value : '',
                        user: userRow ? userRow.Value : '',
                        computer: computerRow ? computerRow.Value : '',
                        domain: domainRow ? domainRow.Value : '',
                        github: githubRow ? githubRow.Value : ''
                    }};
                }},
                
                enabledUsers() {{
                    return this.users.filter(u => u.Enabled === 'True' || u.Enabled === 'TRUE');
                }},
                enabledComputers() {{
                    return this.computers.filter(c => c.Enabled === 'True' || c.Enabled === 'TRUE');
                }},
                disabledComputers() {{
                    return this.computers.filter(c => c.Enabled === 'False' || c.Enabled === 'FALSE' || !c.Enabled);
                }},
                dormantComputers() {{
                    return this.computers.filter(c => {{
                        const logonAge = parseInt(c['Logon Age (days)']);
                        return !isNaN(logonAge) && logonAge > 90;
                    }});
                }},
                computerServers() {{
                    return this.computers.filter(c => c['Operating System'] && c['Operating System'].toLowerCase().includes('server'));
                }},
                computerWorkstations() {{
                    return this.computers.filter(c => c['Operating System'] && !c['Operating System'].toLowerCase().includes('server') && c['Operating System'] !== '');
                }},
                oldPasswordComputers() {{
                    return this.computers.filter(c => {{
                        const pwdAge = parseInt(c['Password Age (days)']);
                        return !isNaN(pwdAge) && pwdAge > 180;
                    }});
                }},
                delegatedComputers() {{
                    return this.computers.filter(c => c['Delegation Type'] && c['Delegation Type'] !== '' && c['Delegation Type'] !== 'None');
                }},
                privilegedUsers() {{
                    return this.users.filter(u => u.AdminCount === '1');
                }},
                passwordNeverExpires() {{
                    return this.users.filter(u => u.PasswordNeverExpires === 'True' || u.PasswordNeverExpires === 'TRUE' || u['Password Never Expires'] === 'True' || u['Password Never Expires'] === 'TRUE');
                }},
                mustChangePassword() {{
                    return this.users.filter(u => u.PasswordExpired === 'True' || u.PasswordExpired === 'TRUE' || u['Must Change Password at Logon'] === 'True' || u['Must Change Password at Logon'] === 'TRUE');
                }},
                cannotChangePassword() {{
                    return this.users.filter(u => u['Cannot Change Password'] === 'True' || u['Cannot Change Password'] === 'TRUE');
                }},
                neverLoggedIn() {{
                    return this.users.filter(u => u['Never Logged in'] === 'True' || u['Never Logged in'] === 'TRUE');
                }},
                
                vulnerableTemplates() {{
                    return this.certTemplates.filter(t => 
                        t['Risk Level'] && t['Risk Level'] !== 'None' && t['Risk Level'] !== 'Low'
                    );
                }},
                
                criticalTemplates() {{
                    return this.certTemplates.filter(t => t['Risk Level'] === 'CRITICAL');
                }},
                
                highRiskTemplates() {{
                    return this.certTemplates.filter(t => t['Risk Level'] === 'HIGH');
                }},
                
                mediumRiskTemplates() {{
                    return this.certTemplates.filter(t => t['Risk Level'] === 'MEDIUM' || t['Risk Level'] === 'Medium');
                }},
                
                usersWithPasswordsInInfo() {{
                    const pwdPatterns = /\b(pw|password|passwort|kennwort|initial|pwd|pass|secret|cred|credential)\b/i;
                    let filtered = this.users.filter(u => 
                        (u.Description && pwdPatterns.test(u.Description)) ||
                        (u.Info && pwdPatterns.test(u.Info))
                    );
                    
                    // Apply sorting
                    if (this.cleartextSortColumn) {{
                        const direction = this.cleartextSortDirection === 'asc' ? 1 : -1;
                        const column = this.cleartextSortColumn;
                        
                        filtered.sort((a, b) => {{
                            // Normal string comparison
                            const aValue = (a[column] || '').toString().toLowerCase();
                            const bValue = (b[column] || '').toString().toLowerCase();
                            
                            if (aValue < bValue) return -1 * direction;
                            if (aValue > bValue) return 1 * direction;
                            return 0;
                        }});
                    }}
                    
                    return filtered;
                }},
                
                dormantUsers() {{
                    return this.users.filter(u => {{
                        const logonAge = parseInt(u['Logon Age (days)']);
                        return !isNaN(logonAge) && logonAge > 180;
                    }});
                }},
                
                staleComputers() {{
                    return this.computers.filter(c => {{
                        const logonAge = parseInt(c['Logon Age (days)']);
                        return !isNaN(logonAge) && logonAge > 90;
                    }});
                }},
                
                lapsReadable() {{
                    return csvData.LAPS ? csvData.LAPS.filter(l => l.Readable === 'True' || l.Readable === 'TRUE') : [];
                }},
                
                krbtgtOldPassword() {{
                    return this.krbtgt.filter(k => {{
                        const pwdAge = parseInt(k['Password Age (days)']);
                        return !isNaN(pwdAge) && pwdAge > 180;
                    }});
                }},
                
                unprotectedPrivilegedUsers() {{
                    // Returns ONLY USER objects (not groups) - prioritize actual accounts to protect
                    let userObjects = this.protectedGroups.filter(obj => obj.Type === 'User');
                    
                    // Sort user objects
                    if (this.protectedGroupsSortColumn) {{
                        const direction = this.protectedGroupsSortDirection === 'asc' ? 1 : -1;
                        const column = this.protectedGroupsSortColumn;
                        
                        userObjects.sort((a, b) => {{
                            // Special handling for Risk Level
                            if (column === 'Risk Level') {{
                                const riskPriority = {{
                                    'CRITICAL': 0,
                                    'HIGH': 1,
                                    'MEDIUM': 2,
                                    'Medium': 2,
                                    'LOW': 3,
                                    'Low': 3,
                                    'INFO': 4,
                                    'Info': 4
                                }};
                                const aPriority = riskPriority[a[column]] !== undefined ? riskPriority[a[column]] : 999;
                                const bPriority = riskPriority[b[column]] !== undefined ? riskPriority[b[column]] : 999;
                                return (aPriority - bPriority) * direction;
                            }}
                            
                            // Special handling for In Protected Users Group (Yes/No)
                            if (column === 'In Protected Users Group') {{
                                const aVal = (a[column] || 'No').toUpperCase() === 'YES' ? 0 : 1;
                                const bVal = (b[column] || 'No').toUpperCase() === 'YES' ? 0 : 1;
                                return (aVal - bVal) * direction;
                            }}
                            
                            // Normal string/text comparison
                            const aValue = (a[column] || '').toString().toLowerCase();
                            const bValue = (b[column] || '').toString().toLowerCase();
                            
                            if (aValue < bValue) return -1 * direction;
                            if (aValue > bValue) return 1 * direction;
                            return 0;
                        }});
                    }}
                    
                    return userObjects;
                }},
                
                protectedGroupObjects() {{
                    // Returns ONLY GROUP objects - these are default Tier-0 groups
                    return this.protectedGroups.filter(obj => obj.Type === 'Group');
                }},
                
                paginatedProtectedUsers() {{
                    // Paginate user objects for performance
                    const start = (this.protectedGroupsCurrentPage - 1) * this.protectedGroupsPerPage;
                    const end = start + this.protectedGroupsPerPage;
                    return this.unprotectedPrivilegedUsers.slice(start, end);
                }},
                
                protectedGroupsTotalPages() {{
                    return Math.ceil(this.unprotectedPrivilegedUsers.length / this.protectedGroupsPerPage);
                }},
                
                machineAccountQuota() {{
                    if (this.domain.length > 0) {{
                        // Domain.csv has Category/Value format
                        const quotaEntry = this.domain.find(d => d.Category === 'ms-DS-MachineAccountQuota');
                        if (quotaEntry) {{
                            const quota = parseInt(quotaEntry.Value);
                            return isNaN(quota) ? 0 : quota;
                        }}
                    }}
                    return 0;
                }},
                
                lapsEnabled() {{
                    return this.laps.filter(l => l['LAPS Enabled'] === 'True' || l['LAPS Enabled'] === 'TRUE');
                }},
                
                serviceAccounts() {{
                    return this.users.filter(u => u.ServicePrincipalNames && u.ServicePrincipalNames !== '');
                }},
                
                weakPasswordPolicy() {{
                    if (this.passwordPolicy.length === 0) return [];
                    const issues = [];
                    
                    // Find policy values by Policy name
                    const minLengthPolicy = this.passwordPolicy.find(p => p.Policy && p.Policy.includes('Minimum password length'));
                    const maxAgePolicy = this.passwordPolicy.find(p => p.Policy && p.Policy.includes('Maximum password age'));
                    const lockoutPolicy = this.passwordPolicy.find(p => p.Policy && p.Policy.includes('Account lockout threshold'));
                    
                    if (minLengthPolicy) {{
                        const minLength = parseInt(minLengthPolicy['Current Value']);
                        if (!isNaN(minLength) && minLength < 14) {{
                            issues.push({{ field: 'Min Length', value: minLengthPolicy['Current Value'], issue: 'Below 14 characters' }});
                        }}
                    }}
                    
                    if (maxAgePolicy) {{
                        const maxAge = parseInt(maxAgePolicy['Current Value']);
                        if (!isNaN(maxAge) && maxAge > 90) {{
                            issues.push({{ field: 'Max Age', value: maxAgePolicy['Current Value'], issue: 'Exceeds 90 days' }});
                        }}
                    }}
                    
                    const complexityPolicy = this.passwordPolicy.find(p => p.Policy && p.Policy.includes('complexity'));
                    if (complexityPolicy) {{
                        const complexityValue = complexityPolicy['Current Value'];
                        if (complexityValue === 'FALSE' || complexityValue === 'False' || complexityValue === 'false') {{
                            issues.push({{ field: 'Complexity', value: complexityValue, issue: 'Complexity requirements disabled' }});
                        }}
                    }}
                    
                    if (lockoutPolicy) {{
                        const lockout = parseInt(lockoutPolicy['Current Value']);
                        if (isNaN(lockout) || lockout === 0) {{
                            issues.push({{ field: 'Lockout', value: lockoutPolicy['Current Value'] || 'Disabled', issue: 'No account lockout' }});
                        }}
                    }}
                    
                    return issues;
                }},
                
                securityIssuesCount() {{
                    let count = 0;
                    if (this.vulnerableCertTemplates.length > 0) count++; // ADCS ESC Vulnerabilities
                    if (this.kerberoastable.length > 0) count++; // Kerberoastable
                    if (this.asreproastable.length > 0) count++; // ASREPRoastable
                    if (this.usersWithPasswordsInInfo.length > 0) count++; // Passwords in user info
                    if (this.lapsReadable.length > 0) count++; // LAPS Readable
                    if (this.passwordPolicy.length > 0) count++; // Password Policy
                    if (this.krbtgtOldPassword.length > 0) count++; // KRBTGT password rotation
                    if (this.protectedGroups.length > 0) count++; // Protected Groups & AdminSDHolder
                    if (this.machineAccountQuota > 0) count++; // Machine Account Quota
                    if (this.unconstrainedDelegationAccounts.length > 0) count++; // Unconstrained Delegation
                    if (this.constrainedDelegationRisks.length > 0) count++; // Constrained Delegation
                    if (this.objectsWithSIDHistory.length > 0) count++; // SID History
                    if (this.foreignSecurityPrincipals.length > 0) count++; // Foreign Security Principals
                    if (this.vulnerableGMSA.length > 0) count++; // gMSA Misconfigurations
                    if (this.legacyOperatingSystems.length > 0) count++; // Legacy Operating Systems
                    if (this.pre2kComputers.length > 0) count++; // Pre-Windows 2000 computers
                    return count;
                }},
                
                // 1. DELEGATION-BASED ATTACKS
                unconstrainedDelegationAccounts() {{
                    let accounts = [];
                    
                    // Helper to assess unconstrained delegation risk
                    const assessUnconstrainedRisk = (enabled, adminCount, lastLogon, logonAgeDays) => {{
                        const isEnabled = enabled === 'True' || enabled === 'TRUE';
                        const isPrivileged = adminCount === '1';
                        const logonAge = parseInt(logonAgeDays);
                        const isActive = !isNaN(logonAge) && logonAge <= 90; // Active within 90 days
                        
                        // Disabled accounts are lower risk (but still need review)
                        if (!isEnabled) {{
                            return isPrivileged ? 'MEDIUM' : 'LOW';
                        }}
                        
                        // Enabled + Privileged + Active = CRITICAL (high-value target, actively used)
                        if (isEnabled && isPrivileged && isActive) {{
                            return 'CRITICAL';
                        }}
                        
                        // Enabled + (Privileged OR Active) = HIGH
                        if (isEnabled && (isPrivileged || isActive)) {{
                            return 'HIGH';
                        }}
                        
                        // Enabled but dormant (not logged in recently) = MEDIUM
                        return 'MEDIUM';
                    }};
                    
                    // Users with unconstrained delegation
                    const users = this.users.filter(u => 
                        (u['Delegation Type'] === 'Unconstrained' || u['Delegation Type'] === 'unconstrained')
                    ).map(u => ({{
                        Type: 'User',
                        Name: u.UserName || u.Name,
                        DN: u.DistinguishedName,
                        'Delegation Type': u['Delegation Type'],
                        'Delegation Protocol': u['Delegation Protocol'],
                        'Delegation Services': u['Delegation Services'],
                        AdminCount: u.AdminCount,
                        Enabled: u.Enabled,
                        'Last Logon': u['Last Logon Date'],
                        'Logon Age (days)': u['Logon Age (days)'],
                        'Password Age (days)': u['Password Age (days)'],
                        'Risk Level': assessUnconstrainedRisk(u.Enabled, u.AdminCount, u['Last Logon Date'], u['Logon Age (days)'])
                    }}));
                    
                    // Computers with unconstrained delegation (excluding DCs)
                    const computers = this.computers.filter(c => {{
                        const isUnconstrainedDelegation = c['Delegation Type'] === 'Unconstrained' || c['Delegation Type'] === 'unconstrained';
                        const isDC = c['Operating System'] && c['Operating System'].toLowerCase().includes('server') && 
                                    (c.UserName || '').toUpperCase().includes('DC');
                        return isUnconstrainedDelegation && !isDC;
                    }}).map(c => ({{
                        Type: 'Computer',
                        Name: c.UserName || c.Name,
                        DN: c['Distinguished Name'],
                        'DNS Hostname': c['DNS Hostname'],
                        'Operating System': c['Operating System'],
                        'IPv4Address': c['IPv4Address'],
                        'Delegation Type': c['Delegation Type'],
                        'Delegation Protocol': c['Delegation Protocol'],
                        'Delegation Services': c['Delegation Services'],
                        AdminCount: c.AdminCount,
                        Enabled: c.Enabled,
                        'Last Logon': c['Last Logon Date'],
                        'Logon Age (days)': c['Logon Age (days)'],
                        'Password Age (days)': c['Password Age (days)'],
                        'Risk Level': assessUnconstrainedRisk(c.Enabled, c.AdminCount, c['Last Logon Date'], c['Logon Age (days)'])
                    }}));
                    
                    accounts = [...users, ...computers];
                    
                    // Apply sorting
                    if (this.delegationSortColumn) {{
                        const direction = this.delegationSortDirection === 'asc' ? 1 : -1;
                        const column = this.delegationSortColumn;
                        
                        accounts.sort((a, b) => {{
                            if (column === 'Risk Level') {{
                                const riskPriority = {{ 'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3 }};
                                const aPriority = riskPriority[a[column]] ?? 999;
                                const bPriority = riskPriority[b[column]] ?? 999;
                                return (aPriority - bPriority) * direction;
                            }}
                            
                            const aValue = (a[column] || '').toString().toLowerCase();
                            const bValue = (b[column] || '').toString().toLowerCase();
                            
                            if (aValue < bValue) return -1 * direction;
                            if (aValue > bValue) return 1 * direction;
                            return 0;
                        }});
                    }}
                    
                    return accounts;
                }},
                
                constrainedDelegationRisks() {{
                    let accounts = [];
                    
                    // Helper function to assess risk level for delegation services
                    const assessDelegationRisk = (services, protocol, adminCount, enabled, dnsHostname) => {{
                        if (!services || services.trim() === '') return 'LOW';
                        
                        const servicesLower = services.toLowerCase();
                        const isEnabled = enabled === 'True' || enabled === 'TRUE';
                        const isPrivileged = adminCount === '1';
                        
                        // Protocol transition (Any protocol) is always CRITICAL when enabled
                        if (protocol && protocol.toLowerCase() === 'any') {{
                            return isEnabled ? 'CRITICAL' : 'MEDIUM';
                        }}
                        
                        // "Any" services with constrained delegation is CRITICAL when enabled
                        if (servicesLower === 'any') {{
                            return isEnabled ? 'CRITICAL' : 'MEDIUM';
                        }}
                        
                        // Check if targeting Domain Controllers (extremely high risk)
                        const targetsDC = dnsHostname && (
                            servicesLower.includes('/dc1.') ||
                            servicesLower.includes('/dc2.') ||
                            servicesLower.includes('/dc.') ||
                            /\\/dc\\d+\\./.test(servicesLower)
                        );
                        
                        // Common high-value service types for privilege escalation
                        const criticalServices = [
                            'ldap/',      // AD queries, modifications, DCSync
                            'cifs/',      // File sharing, remote file access
                            'host/'       // Multiple services including remote management
                        ];
                        
                        const highRiskServices = [
                            'mssql/',     // SQL Server (xp_cmdshell, database access)
                            'wsman/',     // Windows Remote Management (PowerShell remoting)
                            'winrm/',     // Windows Remote Management
                            'termsrv/',   // Remote Desktop Services
                            'http/',      // Web services (some AD services)
                            'https/',     // Secure web services
                            'rpcss/',     // RPC services
                            'gc/'         // Global Catalog (AD queries)
                        ];
                        
                        const mediumRiskServices = [
                            'dns/',       // DNS services
                            'ftp/',       // File transfer
                            'eventlog/',  // Event log access
                            'browser/',   // Computer browser service
                            'netlogon/'   // Netlogon service
                        ];
                        
                        const hasCriticalService = criticalServices.some(svc => servicesLower.includes(svc));
                        const hasHighRiskService = highRiskServices.some(svc => servicesLower.includes(svc));
                        const hasMediumRiskService = mediumRiskServices.some(svc => servicesLower.includes(svc));
                        
                        // Disabled accounts are lower risk
                        if (!isEnabled) {{
                            if (hasCriticalService || targetsDC) return 'MEDIUM';
                            return 'LOW';
                        }}
                        
                        // Critical services to DCs = CRITICAL
                        if (targetsDC && hasCriticalService) {{
                            return 'CRITICAL';
                        }}
                        
                        // Critical services (LDAP/CIFS/HOST) + Enabled = HIGH or CRITICAL
                        if (hasCriticalService) {{
                            return isPrivileged ? 'CRITICAL' : 'HIGH';
                        }}
                        
                        // High-risk services (MSSQL/WSMAN/TERMSRV) + Enabled = MEDIUM or HIGH
                        if (hasHighRiskService) {{
                            return isPrivileged ? 'HIGH' : 'MEDIUM';
                        }}
                        
                        // Medium-risk services or other custom SPNs
                        if (hasMediumRiskService) {{
                            return 'MEDIUM';
                        }}
                        
                        // Other constrained delegations (custom SPNs) - still require review
                        return 'LOW';
                    }};
                    
                    // Users with constrained delegation (all types)
                    const users = this.users.filter(u => 
                        u['Delegation Type'] === 'Constrained' || u['Delegation Type'] === 'constrained'
                    ).map(u => {{
                        const riskLevel = assessDelegationRisk(u['Delegation Services'], u['Delegation Protocol'], u.AdminCount, u.Enabled, null);
                        return {{
                            Type: 'User',
                            Name: u.UserName || u.Name,
                            DN: u.DistinguishedName,
                            'Delegation Services': u['Delegation Services'] || 'N/A',
                            'Delegation Protocol': u['Delegation Protocol'] || 'Kerberos',
                            AdminCount: u.AdminCount,
                            Enabled: u.Enabled,
                            'Password Age (days)': u['Password Age (days)'],
                            'Last Logon': u['Last Logon Date'],
                            'Risk Level': riskLevel
                        }};
                    }});
                    
                    // Computers with constrained delegation (all types)
                    const computers = this.computers.filter(c => 
                        c['Delegation Type'] === 'Constrained' || c['Delegation Type'] === 'constrained'
                    ).map(c => {{
                        const riskLevel = assessDelegationRisk(c['Delegation Services'], c['Delegation Protocol'], c.AdminCount, c.Enabled, c['Delegation Services']);
                        return {{
                            Type: 'Computer',
                            Name: c.UserName || c.Name,
                            DN: c['Distinguished Name'],
                            'DNS Hostname': c['DNS Hostname'],
                            'Operating System': c['Operating System'],
                            'IPv4Address': c['IPv4Address'],
                            'Delegation Services': c['Delegation Services'] || 'N/A',
                            'Delegation Protocol': c['Delegation Protocol'] || 'Kerberos',
                            AdminCount: c.AdminCount,
                            Enabled: c.Enabled,
                            'Password Age (days)': c['Password Age (days)'],
                            'Last Logon': c['Last Logon Date'],
                            'Risk Level': riskLevel
                        }};
                    }});
                    
                    accounts = [...users, ...computers];
                    
                    // Apply sorting
                    if (this.delegationSortColumn) {{
                        const direction = this.delegationSortDirection === 'asc' ? 1 : -1;
                        const column = this.delegationSortColumn;
                        
                        accounts.sort((a, b) => {{
                            if (column === 'Risk Level') {{
                                const riskPriority = {{ 'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3 }};
                                const aPriority = riskPriority[a[column]] ?? 999;
                                const bPriority = riskPriority[b[column]] ?? 999;
                                return (aPriority - bPriority) * direction;
                            }}
                            
                            const aValue = (a[column] || '').toString().toLowerCase();
                            const bValue = (b[column] || '').toString().toLowerCase();
                            
                            if (aValue < bValue) return -1 * direction;
                            if (aValue > bValue) return 1 * direction;
                            return 0;
                        }});
                    }}
                    
                    return accounts;
                }},
                
                userCreatedComputers() {{
                    // Computers with ms-ds-CreatorSid (RBCD opportunity)
                    return this.computers.filter(c => 
                        c['ms-ds-CreatorSid'] && c['ms-ds-CreatorSid'].trim() !== ''
                    );
                }},
                
                // 2. SID HISTORY ABUSE
                objectsWithSIDHistory() {{
                    let objects = [];
                    
                    // Helper to extract domain from SID
                    const extractDomainSID = (sid) => {{
                        if (!sid || sid.trim() === '') return null;
                        const parts = sid.split('-');
                        if (parts.length >= 4) {{
                            return parts.slice(0, -1).join('-'); // Remove RID
                        }}
                        return sid;
                    }};
                    
                    // Helper to check if SID is privileged (RID 500-519)
                    const isPrivilegedSID = (sidHistory) => {{
                        if (!sidHistory) return false;
                        const ridMatch = sidHistory.match(/-([0-9]+)$/);
                        if (ridMatch) {{
                            const rid = parseInt(ridMatch[1]);
                            return rid >= 500 && rid <= 519;
                        }}
                        return false;
                    }};
                    
                    // Get current domain SID
                    let currentDomainSID = null;
                    if (this.users.length > 0) {{
                        currentDomainSID = extractDomainSID(this.users[0].SID);
                    }}
                    
                    // Users with SIDHistory
                    const users = this.users.filter(u => 
                        u.SIDHistory && u.SIDHistory.trim() !== ''
                    ).map(u => {{
                        const sidHistoryDomain = extractDomainSID(u.SIDHistory);
                        const isForeign = currentDomainSID && sidHistoryDomain !== currentDomainSID;
                        const isPrivileged = isPrivilegedSID(u.SIDHistory);
                        
                        let riskLevel = 'MEDIUM';
                        if (isPrivileged && isForeign) riskLevel = 'CRITICAL';
                        else if (isPrivileged || isForeign) riskLevel = 'HIGH';
                        
                        return {{
                            Type: 'User',
                            Name: u.UserName || u.Name,
                            DN: u.DistinguishedName,
                            SID: u.SID,
                            SIDHistory: u.SIDHistory,
                            AdminCount: u.AdminCount,
                            Enabled: u.Enabled,
                            'Foreign Domain': isForeign ? 'Yes' : 'No',
                            'Privileged SID': isPrivileged ? 'Yes' : 'No',
                            'Risk Level': riskLevel
                        }};
                    }});
                    
                    // Computers with SIDHistory
                    const computers = this.computers.filter(c => 
                        c.SIDHistory && c.SIDHistory.trim() !== ''
                    ).map(c => {{
                        const sidHistoryDomain = extractDomainSID(c.SIDHistory);
                        const isForeign = currentDomainSID && sidHistoryDomain !== currentDomainSID;
                        
                        return {{
                            Type: 'Computer',
                            Name: c.UserName || c.Name,
                            DN: c['Distinguished Name'],
                            SID: c.SID,
                            SIDHistory: c.SIDHistory,
                            'Operating System': c['Operating System'],
                            Enabled: c.Enabled,
                            'Foreign Domain': isForeign ? 'Yes' : 'No',
                            'Privileged SID': 'N/A',
                            'Risk Level': isForeign ? 'HIGH' : 'MEDIUM'
                        }};
                    }});
                    
                    // Groups with SIDHistory
                    const groups = this.groups.filter(g => 
                        g.SIDHistory && g.SIDHistory.trim() !== ''
                    ).map(g => {{
                        const sidHistoryDomain = extractDomainSID(g.SIDHistory);
                        const isForeign = currentDomainSID && sidHistoryDomain !== currentDomainSID;
                        const isPrivileged = g.AdminCount === '1';
                        
                        let riskLevel = 'MEDIUM';
                        if (isPrivileged && isForeign) riskLevel = 'CRITICAL';
                        else if (isPrivileged || isForeign) riskLevel = 'HIGH';
                        
                        return {{
                            Type: 'Group',
                            Name: g.Name,
                            DN: g.DistinguishedName,
                            SID: g.SID,
                            SIDHistory: g.SIDHistory,
                            AdminCount: g.AdminCount,
                            'Foreign Domain': isForeign ? 'Yes' : 'No',
                            'Privileged SID': isPrivileged ? 'Yes' : 'No',
                            'Risk Level': riskLevel
                        }};
                    }});
                    
                    objects = [...users, ...computers, ...groups];
                    
                    // Apply sorting
                    if (this.sidHistorySortColumn) {{
                        const direction = this.sidHistorySortDirection === 'asc' ? 1 : -1;
                        const column = this.sidHistorySortColumn;
                        
                        objects.sort((a, b) => {{
                            if (column === 'Risk Level') {{
                                const riskPriority = {{ 'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3 }};
                                const aPriority = riskPriority[a[column]] ?? 999;
                                const bPriority = riskPriority[b[column]] ?? 999;
                                return (aPriority - bPriority) * direction;
                            }}
                            
                            const aValue = (a[column] || '').toString().toLowerCase();
                            const bValue = (b[column] || '').toString().toLowerCase();
                            
                            if (aValue < bValue) return -1 * direction;
                            if (aValue > bValue) return 1 * direction;
                            return 0;
                        }});
                    }}
                    
                    return objects;
                }},
                
                // 3. PRIVILEGED GROUP MEMBERSHIP ANALYSIS
                foreignSecurityPrincipals() {{
                    let foreignPrincipals = [];
                    
                    // Get current domain SID and name
                    let currentDomainSID = null;
                    let currentDomainName = null;
                    let forestRootDomain = null;
                    
                    if (this.users.length > 0) {{
                        const firstUserSID = this.users[0].SID;
                        if (firstUserSID) {{
                            const parts = firstUserSID.split('-');
                            if (parts.length >= 4) {{
                                currentDomainSID = parts.slice(0, -1).join('-');
                            }}
                        }}
                    }}
                    
                    // Get current domain name
                    if (this.domain.length > 0) {{
                        const domainEntry = this.domain.find(d => d.Category === 'Name');
                        if (domainEntry) {{
                            currentDomainName = domainEntry.Value.toLowerCase();
                        }}
                    }}
                    
                    // Get forest root domain name
                    if (this.forest.length > 0) {{
                        const forestEntry = this.forest.find(f => f.Category === 'Name');
                        if (forestEntry) {{
                            forestRootDomain = forestEntry.Value.toLowerCase();
                        }}
                    }}
                    
                    if (!currentDomainSID) return [];
                    
                    // Check privileged groups
                    const privilegedGroups = ['Administrators', 'Domain Admins', 'Enterprise Admins', 
                                             'Schema Admins', 'Account Operators', 'Backup Operators',
                                             'Server Operators', 'Print Operators', 'DnsAdmins'];
                    
                    privilegedGroups.forEach(groupName => {{
                        const memberships = this.groupMembers.filter(gm => 
                            gm['Group Name'] === groupName
                        );
                        
                        memberships.forEach(member => {{
                            const memberSID = member['Member SID'];
                            // Check if SID is foreign: either from different domain or marked as ForeignSecurityPrincipal
                            const isForeignSID = memberSID && 
                                                 (memberSID.startsWith('ForeignSecurityPrincipal:') || 
                                                  (!memberSID.startsWith(currentDomainSID) && memberSID.startsWith('S-1-5-21-')));
                            
                            if (isForeignSID) {{
                                // Extract foreign domain name
                                let foreignDomain = null;
                                if (memberSID.startsWith('ForeignSecurityPrincipal:')) {{
                                    foreignDomain = memberSID.replace('ForeignSecurityPrincipal:', '').toLowerCase();
                                }}
                                
                                // Determine risk level based on domain trust and privileges
                                let riskLevel;
                                const memberName = member['Member Name'] || member['Member UserName'];
                                const isFromForestRoot = foreignDomain && forestRootDomain && foreignDomain === forestRootDomain;
                                
                                // Risk assessment:
                                // - Parent domain (forest root): MEDIUM - architectural by design, but parent compromise = child compromise
                                // - External domain with admin group: CRITICAL - unexpected cross-domain privileged access
                                // - External domain with non-admin group: HIGH - unexpected cross-domain access
                                if (isFromForestRoot) {{
                                    riskLevel = 'MEDIUM';  // Trust-based risk: parent domain compromise affects child
                                }} else {{
                                    riskLevel = groupName.includes('Admin') ? 'CRITICAL' : 'HIGH';  // External domain = critical issue
                                }}
                                
                                foreignPrincipals.push({{
                                    'Group Name': groupName,
                                    'Member Name': memberName,
                                    'Member SID': memberSID,
                                    'Account Type': member.AccountType,
                                    'Risk Level': riskLevel
                                }});
                            }}
                        }});
                    }});
                    
                    // Apply sorting
                    if (this.foreignPrincipalsSortColumn) {{
                        const direction = this.foreignPrincipalsSortDirection === 'asc' ? 1 : -1;
                        const column = this.foreignPrincipalsSortColumn;
                        
                        foreignPrincipals.sort((a, b) => {{
                            if (column === 'Risk Level') {{
                                const riskPriority = {{ 'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3 }};
                                const aPriority = riskPriority[a[column]] ?? 999;
                                const bPriority = riskPriority[b[column]] ?? 999;
                                return (aPriority - bPriority) * direction;
                            }}
                            
                            const aValue = (a[column] || '').toString().toLowerCase();
                            const bValue = (b[column] || '').toString().toLowerCase();
                            
                            if (aValue < bValue) return -1 * direction;
                            if (aValue > bValue) return 1 * direction;
                            return 0;
                        }});
                    }}
                    
                    return foreignPrincipals;
                }},
                
                emptyPrivilegedGroups() {{
                    const privilegedGroups = this.groups.filter(g => g.AdminCount === '1');
                    
                    return privilegedGroups.filter(group => {{
                        const hasMembers = this.groupMembers.some(gm => 
                            gm['Group Name'] === group.Name
                        );
                        return !hasMembers;
                    }});
                }},
                
                // 4. SERVICE ACCOUNT VULNERABILITIES
                vulnerableGMSA() {{
                    let vulnerable = [];
                    
                    this.gmsa.forEach(gmsaAccount => {{
                        const issues = [];
                        let riskLevel = 'LOW';
                        
                        // Check for excessive read permissions
                        const allowedToRetrieve = gmsaAccount['Allowed To Retrieve Password'] || '';
                        if (allowedToRetrieve.toLowerCase().includes('domain users') || 
                            allowedToRetrieve.toLowerCase().includes('everyone') ||
                            allowedToRetrieve.toLowerCase().includes('authenticated users')) {{
                            issues.push('Excessive retrieval permissions');
                            riskLevel = 'HIGH';
                        }}
                        
                        // Check for excessive write permissions
                        const writePerms = gmsaAccount['Write Permissions'] || '';
                        if (writePerms.toLowerCase().includes('domain users') || 
                            writePerms.toLowerCase().includes('everyone')) {{
                            issues.push('Excessive write permissions');
                            riskLevel = 'HIGH';
                        }}
                        
                        // Check for stale password rotation
                        const pwdAge = parseInt(gmsaAccount['Password Age (days)']);
                        const rotationInterval = parseInt(gmsaAccount['Password Rotation Interval (days)']);
                        if (!isNaN(pwdAge) && !isNaN(rotationInterval) && pwdAge > (rotationInterval + 5)) {{
                            issues.push('Password rotation delayed');
                            if (riskLevel === 'LOW') riskLevel = 'MEDIUM';
                        }}
                        
                        // Check if gMSA has delegation configured
                        const delegationServices = gmsaAccount['Delegation Services'] || '';
                        if (delegationServices && delegationServices.trim() !== '') {{
                            issues.push('Has delegation configured');
                            if (riskLevel === 'LOW') riskLevel = 'MEDIUM';
                        }}
                        
                        if (issues.length > 0) {{
                            vulnerable.push({{
                                Name: gmsaAccount['SAM Account Name'] || gmsaAccount.Name,
                                DN: gmsaAccount['Distinguished Name'],
                                'Allowed To Retrieve': allowedToRetrieve,
                                'Write Permissions': writePerms,
                                'Password Age (days)': gmsaAccount['Password Age (days)'],
                                'Rotation Interval (days)': gmsaAccount['Password Rotation Interval (days)'],
                                'Delegation Services': delegationServices,
                                Issues: issues.join('; '),
                                'Risk Level': riskLevel
                            }});
                        }}
                    }});
                    
                    // Apply sorting
                    if (this.gmsaVulnSortColumn) {{
                        const direction = this.gmsaVulnSortDirection === 'asc' ? 1 : -1;
                        const column = this.gmsaVulnSortColumn;
                        
                        vulnerable.sort((a, b) => {{
                            if (column === 'Risk Level') {{
                                const riskPriority = {{ 'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3 }};
                                const aPriority = riskPriority[a[column]] ?? 999;
                                const bPriority = riskPriority[b[column]] ?? 999;
                                return (aPriority - bPriority) * direction;
                            }}
                            
                            if (column === 'Password Age (days)' || column === 'Rotation Interval (days)') {{
                                const aValue = parseInt(a[column]) || 0;
                                const bValue = parseInt(b[column]) || 0;
                                return (aValue - bValue) * direction;
                            }}
                            
                            const aValue = (a[column] || '').toString().toLowerCase();
                            const bValue = (b[column] || '').toString().toLowerCase();
                            
                            if (aValue < bValue) return -1 * direction;
                            if (aValue > bValue) return 1 * direction;
                            return 0;
                        }});
                    }}
                    
                    return vulnerable;
                }},
                
                // 5. LEGACY OPERATING SYSTEMS
                legacyOperatingSystems() {{
                    let legacySystems = [];
                    
                    // Current date for EOL calculations
                    const now = new Date();
                    const twelveMonthsFromNow = new Date(now.getTime() + (365 * 24 * 60 * 60 * 1000));
                    
                    // Build number to version mapping
                    const buildMapping = {{
                        // Windows 11 builds
                        '22000': '21H2',
                        '22621': '22H2',
                        '22631': '23H2',
                        '26100': '24H2',
                        '26200': '25H2',
                        '28000': '26H1',
                        // Windows 10 builds
                        '10240': '1507',
                        '10586': '1511',
                        '14393': '1607',
                        '15063': '1703',
                        '16299': '1709',
                        '17134': '1803',
                        '17763': '1809',
                        '18362': '1903',
                        '18363': '1909',
                        '19041': '2004',
                        '19042': '20H2',
                        '19043': '21H1',
                        '19044': '21H2',
                        '19045': '22H2'
                    }};
                    
                    // EOL database by OS and edition
                    const eolDatabase = {{
                        // Windows Server (by build number)
                        'Server 2003': {{ securityEnd: '2015-07-14', esuEnd: null }},
                        'Server 2008': {{ securityEnd: '2020-01-14', esuEnd: '2023-01-10' }},
                        'Server 2008 R2': {{ securityEnd: '2020-01-14', esuEnd: '2023-01-10' }},
                        'Server 2012': {{ securityEnd: '2023-10-10', esuEnd: '2026-10-13' }},
                        'Server 2012 R2': {{ securityEnd: '2023-10-10', esuEnd: '2026-10-13' }},
                        'Server 2016': {{ securityEnd: '2027-01-12', esuEnd: null }},
                        // Server 2019 and later not included (support until 2029+)
                        
                        // Windows client OS (by version and edition)
                        'XP': {{ securityEnd: '2014-04-08', esuEnd: null }},
                        'Vista': {{ securityEnd: '2017-04-11', esuEnd: null }},
                        '7': {{ securityEnd: '2020-01-14', esuEnd: null }},
                        '8': {{ securityEnd: '2016-01-12', esuEnd: null }},
                        '8.1': {{ securityEnd: '2023-01-10', esuEnd: null }},
                        
                        // Windows 10 by version
                        '10-1507': {{ securityEnd: '2025-10-14', esuEnd: null }},
                        '10-1507-E-LTSC': {{ securityEnd: '2025-10-14', esuEnd: null }},
                        '10-1511': {{ securityEnd: '2017-10-10', esuEnd: null }},
                        '10-1607': {{ securityEnd: '2026-10-13', esuEnd: null }},
                        '10-1607-E-LTSC': {{ securityEnd: '2026-10-13', esuEnd: null }},
                        '10-1703': {{ securityEnd: '2019-10-08', esuEnd: null }},
                        '10-1709': {{ securityEnd: '2020-10-13', esuEnd: null }},
                        '10-1803': {{ securityEnd: '2021-05-11', esuEnd: null }},
                        '10-1809': {{ securityEnd: '2021-05-11', esuEnd: null }},
                        '10-1809-E-LTSC': {{ securityEnd: '2029-01-09', esuEnd: null }}, // Still supported
                        '10-1903': {{ securityEnd: '2020-12-08', esuEnd: null }},
                        '10-1909': {{ securityEnd: '2022-05-10', esuEnd: null }},
                        '10-2004': {{ securityEnd: '2021-12-14', esuEnd: null }},
                        '10-20H2': {{ securityEnd: '2023-05-09', esuEnd: null }},
                        '10-21H1': {{ securityEnd: '2022-12-13', esuEnd: null }},
                        '10-21H2': {{ securityEnd: '2024-06-11', esuEnd: null }},
                        '10-21H2-E-LTSC': {{ securityEnd: '2027-01-12', esuEnd: null }},
                        '10-22H2': {{ securityEnd: '2025-10-14', esuEnd: '2028-10-10' }},
                        
                        // Windows 11 by version and edition
                        '11-21H2-Pro': {{ securityEnd: '2023-10-10', esuEnd: null }},
                        '11-21H2-Enterprise': {{ securityEnd: '2024-10-08', esuEnd: null }},
                        '11-22H2-Pro': {{ securityEnd: '2024-10-08', esuEnd: null }},
                        '11-22H2-Enterprise': {{ securityEnd: '2025-10-14', esuEnd: null }},
                        '11-23H2-Pro': {{ securityEnd: '2025-11-11', esuEnd: null }},
                        '11-23H2-Enterprise': {{ securityEnd: '2026-11-10', esuEnd: null }},
                        '11-24H2-Pro': {{ securityEnd: '2026-10-13', esuEnd: null }},
                        '11-24H2-Enterprise': {{ securityEnd: '2027-10-12', esuEnd: null }},
                        '11-25H2-Pro': {{ securityEnd: '2027-10-12', esuEnd: null }},
                        '11-25H2-Enterprise': {{ securityEnd: '2028-10-10', esuEnd: null }},
                        // 26H1 and later not included (support until 2028+)
                        
                        // Ubuntu LTS
                        'Ubuntu 16.04': {{ securityEnd: '2021-04-02', esuEnd: '2026-04-02' }},
                        'Ubuntu 18.04': {{ securityEnd: '2023-05-31', esuEnd: '2028-04-01' }},
                        'Ubuntu 20.04': {{ securityEnd: '2025-05-31', esuEnd: '2030-04-02' }},
                        'Ubuntu 22.04': {{ securityEnd: '2027-04-01', esuEnd: '2032-04-09' }},
                        
                        // Debian
                        'Debian 9': {{ securityEnd: '2020-07-18', esuEnd: '2022-07-01' }},
                        'Debian 10': {{ securityEnd: '2022-09-10', esuEnd: '2024-06-30' }},
                        'Debian 11': {{ securityEnd: '2024-08-14', esuEnd: '2026-08-31' }},
                        'Debian 12': {{ securityEnd: '2026-06-10', esuEnd: '2028-06-30' }}
                    }};
                    
                    this.computers.forEach(computer => {{
                        const os = computer['Operating System'] || '';
                        const enabled = computer.Enabled === 'True' || computer.Enabled === 'TRUE';
                        
                        let eolInfo = null;
                        let osDisplayName = '';
                        
                        // Extract build number from format like "10.0 (17763)"
                        const buildMatch = os.match(/\\((\\d{{5}})\\)/);
                        const buildNumber = buildMatch ? buildMatch[1] : null;
                        const version = buildNumber ? buildMapping[buildNumber] : null;
                        
                        // Detect OS type and edition
                        if (/Windows Server 2003/i.test(os)) {{
                            eolInfo = eolDatabase['Server 2003'];
                            osDisplayName = 'Windows Server 2003';
                        }}
                        else if (/Windows Server 2008 R2/i.test(os)) {{
                            eolInfo = eolDatabase['Server 2008 R2'];
                            osDisplayName = 'Windows Server 2008 R2';
                        }}
                        else if (/Windows Server 2008(?! R2)/i.test(os)) {{
                            eolInfo = eolDatabase['Server 2008'];
                            osDisplayName = 'Windows Server 2008';
                        }}
                        else if (/Windows Server 2012 R2/i.test(os)) {{
                            eolInfo = eolDatabase['Server 2012 R2'];
                            osDisplayName = 'Windows Server 2012 R2';
                        }}
                        else if (/Windows Server 2012(?! R2)/i.test(os)) {{
                            eolInfo = eolDatabase['Server 2012'];
                            osDisplayName = 'Windows Server 2012';
                        }}
                        else if (/Windows Server 2016/i.test(os)) {{
                            eolInfo = eolDatabase['Server 2016'];
                            osDisplayName = 'Windows Server 2016';
                        }}
                        // Server 2019, 2022, 2025 not included (support until 2029+)
                        
                        else if (/Windows 11/i.test(os) && version) {{
                            const isEnterprise = /Enterprise/i.test(os);
                            const edition = isEnterprise ? 'Enterprise' : 'Pro';
                            const key = `11-${{version}}-${{edition}}`;
                            eolInfo = eolDatabase[key];
                            osDisplayName = `Windows 11 ${{version}} (${{edition}})`;
                        }}
                        else if (/Windows 10/i.test(os) && version) {{
                            const isEnterprise = /Enterprise/i.test(os);
                            const isLTSC = /LTSC/i.test(os);
                            let key = `10-${{version}}`;
                            if (isEnterprise && isLTSC) {{
                                key = `10-${{version}}-E-LTSC`;
                            }}
                            eolInfo = eolDatabase[key];
                            osDisplayName = isLTSC ? `Windows 10 ${{version}} LTSC` : `Windows 10 ${{version}}`;
                        }}
                        else if (/Windows XP/i.test(os)) {{
                            eolInfo = eolDatabase['XP'];
                            osDisplayName = 'Windows XP';
                        }}
                        else if (/Windows Vista/i.test(os)) {{
                            eolInfo = eolDatabase['Vista'];
                            osDisplayName = 'Windows Vista';
                        }}
                        else if (/Windows 7/i.test(os)) {{
                            eolInfo = eolDatabase['7'];
                            osDisplayName = 'Windows 7';
                        }}
                        else if (/Windows 8\\.1/i.test(os)) {{
                            eolInfo = eolDatabase['8.1'];
                            osDisplayName = 'Windows 8.1';
                        }}
                        else if (/Windows 8(?!\\.1)/i.test(os)) {{
                            eolInfo = eolDatabase['8'];
                            osDisplayName = 'Windows 8';
                        }}
                        else if (/Ubuntu.*16\\.04/i.test(os)) {{
                            eolInfo = eolDatabase['Ubuntu 16.04'];
                            osDisplayName = 'Ubuntu 16.04 LTS';
                        }}
                        else if (/Ubuntu.*18\\.04/i.test(os)) {{
                            eolInfo = eolDatabase['Ubuntu 18.04'];
                            osDisplayName = 'Ubuntu 18.04 LTS';
                        }}
                        else if (/Ubuntu.*20\\.04/i.test(os)) {{
                            eolInfo = eolDatabase['Ubuntu 20.04'];
                            osDisplayName = 'Ubuntu 20.04 LTS';
                        }}
                        else if (/Ubuntu.*22\\.04/i.test(os)) {{
                            eolInfo = eolDatabase['Ubuntu 22.04'];
                            osDisplayName = 'Ubuntu 22.04 LTS';
                        }}
                        else if (/Debian.*9/i.test(os)) {{
                            eolInfo = eolDatabase['Debian 9'];
                            osDisplayName = 'Debian 9 (Stretch)';
                        }}
                        else if (/Debian.*10/i.test(os)) {{
                            eolInfo = eolDatabase['Debian 10'];
                            osDisplayName = 'Debian 10 (Buster)';
                        }}
                        else if (/Debian.*11/i.test(os)) {{
                            eolInfo = eolDatabase['Debian 11'];
                            osDisplayName = 'Debian 11 (Bullseye)';
                        }}
                        else if (/Debian.*12/i.test(os)) {{
                            eolInfo = eolDatabase['Debian 12'];
                            osDisplayName = 'Debian 12 (Bookworm)';
                        }}
                        
                        // If we found EOL info, check if it should be flagged
                        if (eolInfo) {{
                            const securityEndDate = new Date(eolInfo.securityEnd);
                            const esuEndDate = eolInfo.esuEnd ? new Date(eolInfo.esuEnd) : null;
                            
                            let shouldFlag = false;
                            let riskLevel = 'LOW';
                            let eolStatus = '';
                            let relevantEndDate = securityEndDate;
                            
                            // CRITICAL: Security support ended
                            if (now > securityEndDate) {{
                                shouldFlag = true;
                                riskLevel = 'CRITICAL';
                                eolStatus = 'End-of-Life';
                                relevantEndDate = securityEndDate;
                            }}
                            // INFO: Security support ends within 12 months
                            else if (securityEndDate <= twelveMonthsFromNow) {{
                                shouldFlag = true;
                                riskLevel = 'INFO';
                                eolStatus = 'SOON EOL';
                                relevantEndDate = securityEndDate;
                            }}
                            
                            // Adjust risk for disabled systems (reduce by one level)
                            if (!enabled && shouldFlag) {{
                                if (riskLevel === 'CRITICAL') riskLevel = 'HIGH';
                                else if (riskLevel === 'INFO') riskLevel = 'LOW';
                            }}
                            
                            // Only add to list if we should flag it
                            if (shouldFlag) {{
                                // Calculate days until/since EOL
                                const daysDiff = Math.floor((now - relevantEndDate) / (1000 * 60 * 60 * 24));
                                
                                // For SOON EOL (negative days means future EOL), show countdown
                                let daysDisplay;
                                if (daysDiff > 0) {{
                                    // Already EOL - show positive days
                                    daysDisplay = daysDiff;
                                }} else {{
                                    // SOON EOL - show negative days (countdown)
                                    daysDisplay = daysDiff; // This will be negative
                                }}
                                
                                // Format EOL date
                                const eolDateStr = relevantEndDate.toISOString().split('T')[0];
                                
                                legacySystems.push({{
                                    Name: computer.Name || computer.UserName,
                                    'DNS Hostname': computer.DNSHostName || computer['DNS Hostname'] || '',
                                    'Operating System': os,
                                    'OS Version': osDisplayName,
                                    'IPv4Address': computer.IPv4Address || computer['IPv4 Address'] || '',
                                    Enabled: enabled ? 'Yes' : 'No',
                                    'EOL Date': eolDateStr,
                                    'Days Since EOL': daysDisplay,
                                    'EOL Status': eolStatus,
                                    'Logon Age (days)': computer['Logon Age (days)'] || '',
                                    'Risk Level': riskLevel,
                                    DN: computer['Distinguished Name'] || computer.DistinguishedName || ''
                                }});
                            }}
                        }}
                    }});
                    
                    // Apply sorting
                    if (this.legacyOsSortColumn) {{
                        const direction = this.legacyOsSortDirection === 'asc' ? 1 : -1;
                        const column = this.legacyOsSortColumn;
                        
                        legacySystems = [...legacySystems].sort((a, b) => {{
                            if (column === 'Risk Level') {{
                                const riskPriority = {{ 'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'INFO': 3, 'LOW': 4 }};
                                const aPriority = riskPriority[a[column]] ?? 999;
                                const bPriority = riskPriority[b[column]] ?? 999;
                                if (aPriority !== bPriority) {{
                                    return (aPriority - bPriority) * direction;
                                }}
                                // If risk levels are equal, sort by days since EOL as tiebreaker
                                const aDays = parseInt(a['Days Since EOL']) || 0;
                                const bDays = parseInt(b['Days Since EOL']) || 0;
                                if (aDays !== bDays) {{
                                    return (bDays - aDays) * direction;
                                }}
                                // Final tiebreaker: sort by computer name
                                const aName = (a['Name'] || '').toString().toLowerCase();
                                const bName = (b['Name'] || '').toString().toLowerCase();
                                if (aName < bName) return -1 * direction;
                                if (aName > bName) return 1 * direction;
                                return 0;
                            }}
                            
                            if (column === 'EOL Status') {{
                                // Priority sort: End-of-Life (CRITICAL) > SOON EOL (INFO)
                                const statusPriority = {{ 'End-of-Life': 0, 'SOON EOL': 1 }};
                                const aPriority = statusPriority[a[column]] ?? 999;
                                const bPriority = statusPriority[b[column]] ?? 999;
                                if (aPriority !== bPriority) {{
                                    return (aPriority - bPriority) * direction;
                                }}
                                // If status is equal, sort by days since EOL as tiebreaker
                                const aDays = parseInt(a['Days Since EOL']) || 0;
                                const bDays = parseInt(b['Days Since EOL']) || 0;
                                if (aDays !== bDays) {{
                                    return (bDays - aDays) * direction;
                                }}
                                // Final tiebreaker: sort by computer name
                                const aName = (a['Name'] || '').toString().toLowerCase();
                                const bName = (b['Name'] || '').toString().toLowerCase();
                                if (aName < bName) return -1 * direction;
                                if (aName > bName) return 1 * direction;
                                return 0;
                            }}
                            
                            if (column === 'Days Since EOL') {{
                                const aValue = parseInt(a[column]) || 0;
                                const bValue = parseInt(b[column]) || 0;
                                
                                // Sorting logic for mixed positive (past EOL) and negative (SOON EOL) values:
                                // Ascending: Most critical first (past EOL with highest days > SOON EOL with lowest days until)
                                //   - Past EOL (positive): Higher values more critical (e.g., 365 > 30 since EOL)
                                //   - SOON EOL (negative): Less negative more critical (e.g., -30 > -365 until EOL)
                                // Descending: Least critical first (reverse of above)
                                
                                // For ascending (direction = 1), we want: bValue - aValue (descending numeric order)
                                // Examples with ascending:
                                //   365 vs 30: 30 - 365 = -335 (365 comes first) ✓
                                //   -30 vs -365: -365 - (-30) = -335 (-30 comes first) ✓  
                                //   365 vs -30: -30 - 365 = -395 (365 comes first) ✓
                                if (aValue !== bValue) {{
                                    return (bValue - aValue) * direction;
                                }}
                                // Tiebreaker: sort by computer name
                                const aName = (a['Name'] || '').toString().toLowerCase();
                                const bName = (b['Name'] || '').toString().toLowerCase();
                                if (aName < bName) return -1 * direction;
                                if (aName > bName) return 1 * direction;
                                return 0;
                            }}
                            
                            if (column === 'Logon Age (days)') {{
                                // Handle empty, null, undefined, and parse numeric values
                                let aValue = 999999; // Default for "never logged in"
                                let bValue = 999999;
                                
                                if (a[column] && a[column] !== '') {{
                                    const parsed = parseInt(a[column]);
                                    if (!isNaN(parsed)) {{
                                        aValue = parsed;
                                    }}
                                }}
                                
                                if (b[column] && b[column] !== '') {{
                                    const parsed = parseInt(b[column]);
                                    if (!isNaN(parsed)) {{
                                        bValue = parsed;
                                    }}
                                }}
                                
                                if (aValue !== bValue) {{
                                    return (aValue - bValue) * direction;
                                }}
                                // Tiebreaker: sort by computer name
                                const aName = (a['Name'] || '').toString().toLowerCase();
                                const bName = (b['Name'] || '').toString().toLowerCase();
                                if (aName < bName) return -1 * direction;
                                if (aName > bName) return 1 * direction;
                                return 0;
                            }}
                            
                            if (column === 'EOL Date') {{
                                // Sort dates properly
                                const aValue = a[column] || '';
                                const bValue = b[column] || '';
                                if (aValue !== bValue) {{
                                    if (aValue < bValue) return -1 * direction;
                                    if (aValue > bValue) return 1 * direction;
                                }}
                                // Tiebreaker: sort by computer name
                                const aName = (a['Name'] || '').toString().toLowerCase();
                                const bName = (b['Name'] || '').toString().toLowerCase();
                                if (aName < bName) return -1 * direction;
                                if (aName > bName) return 1 * direction;
                                return 0;
                            }}
                            
                            const aValue = (a[column] || '').toString().toLowerCase();
                            const bValue = (b[column] || '').toString().toLowerCase();
                            
                            if (aValue !== bValue) {{
                                if (aValue < bValue) return -1 * direction;
                                if (aValue > bValue) return 1 * direction;
                            }}
                            // Tiebreaker: sort by computer name (unless already sorting by Name)
                            if (column !== 'Name') {{
                                const aName = (a['Name'] || '').toString().toLowerCase();
                                const bName = (b['Name'] || '').toString().toLowerCase();
                                if (aName < bName) return -1 * direction;
                                if (aName > bName) return 1 * direction;
                            }}
                            return 0;
                        }});
                    }}
                    
                    // Filter out disabled systems
                    return legacySystems.filter(s => s.Enabled === 'Yes');
                }},
                
                paginatedLegacyOS() {{
                    const start = (this.legacyOsPage - 1) * this.itemsPerPage;
                    const end = start + this.itemsPerPage;
                    return this.legacyOperatingSystems.slice(start, end);
                }},

                pre2kComputers() {{
                    return this.computers.filter(c =>
                        ['True', 'true', 'Yes'].includes(c['Pre2K Computer']) &&
                        ['True', 'true', 'Yes'].includes(c.Enabled)
                    );
                }},

                paginatedPre2k() {{
                    const start = (this.pre2kPage - 1) * this.itemsPerPage;
                    return this.pre2kComputers.slice(start, start + this.itemsPerPage);
                }},
                
                paginatedUnconstrainedDelegation() {{
                    const start = (this.unconstrainedDelegationPage - 1) * this.itemsPerPage;
                    const end = start + this.itemsPerPage;
                    return this.unconstrainedDelegationAccounts.slice(start, end);
                }},
                
                paginatedConstrainedDelegation() {{
                    const start = (this.constrainedDelegationPage - 1) * this.itemsPerPage;
                    const end = start + this.itemsPerPage;
                    return this.constrainedDelegationRisks.slice(start, end);
                }},
                
                paginatedSIDHistory() {{
                    const start = (this.sidHistoryPage - 1) * this.itemsPerPage;
                    const end = start + this.itemsPerPage;
                    return this.objectsWithSIDHistory.slice(start, end);
                }},
                
                paginatedForeignPrincipals() {{
                    const start = (this.foreignPrincipalsPage - 1) * this.itemsPerPage;
                    const end = start + this.itemsPerPage;
                    return this.foreignSecurityPrincipals.slice(start, end);
                }},
                
                paginatedGMSAVuln() {{
                    const start = (this.gmsaVulnPage - 1) * this.itemsPerPage;
                    const end = start + this.itemsPerPage;
                    return this.vulnerableGMSA.slice(start, end);
                }},
                
                criticalFindings() {{
                    let findings = [];
                    
                    // ESC vulnerabilities (CRITICAL only)
                    findings.push(...this.certTemplates.filter(t => t['Risk Level'] === 'CRITICAL'));
                    
                    // Kerberoastable accounts
                    findings.push(...this.kerberoastable);
                    
                    // ASREPRoastable accounts
                    findings.push(...this.asreproastable);
                    
                    // Passwords in descriptions
                    findings.push(...this.usersWithPasswordsInInfo);
                    
                    return findings;
                }},
                
                filteredUsers() {{
                    let filtered = [...this.users];
                    
                    // Apply search
                    if (this.userSearch) {{
                        const search = this.userSearch.toLowerCase();
                        filtered = filtered.filter(u => 
                            (u.SAMAccountName && u.SAMAccountName.toLowerCase().includes(search)) ||
                            (u.Name && u.Name.toLowerCase().includes(search))
                        );
                    }}
                    
                    // Apply filter
                    switch (this.userFilter) {{
                        case 'enabled':
                            filtered = filtered.filter(u => u.Enabled === 'True' || u.Enabled === 'TRUE');
                            break;
                        case 'disabled':
                            filtered = filtered.filter(u => u.Enabled === 'False' || u.Enabled === 'FALSE' || !u.Enabled);
                            break;
                        case 'never_expires':
                            filtered = filtered.filter(u => u.PasswordNeverExpires === 'True' || u.PasswordNeverExpires === 'TRUE' || u['Password Never Expires'] === 'True' || u['Password Never Expires'] === 'TRUE');
                            break;
                        case 'must_change':
                            filtered = filtered.filter(u => u.PasswordExpired === 'True' || u.PasswordExpired === 'TRUE' || u['Must Change Password at Logon'] === 'True' || u['Must Change Password at Logon'] === 'TRUE');
                            break;
                        case 'privileged':
                            filtered = filtered.filter(u => u.AdminCount === '1');
                            break;
                        case 'dormant':
                            filtered = filtered.filter(u => {{
                                const age = parseInt(u['Logon Age (days)']);
                                return !isNaN(age) && age > 90;
                            }});
                            break;
                        case 'cannot_change':
                            filtered = filtered.filter(u => u['Cannot Change Password'] === 'True' || u['Cannot Change Password'] === 'TRUE');
                            break;
                        case 'never_logged':
                            filtered = filtered.filter(u => u['Never Logged in'] === 'True' || u['Never Logged in'] === 'TRUE');
                            break;
                    }}
                    
                    // Apply sorting
                    if (this.userSortColumn) {{
                        const direction = this.userSortDirection === 'asc' ? 1 : -1;
                        const column = this.userSortColumn;
                        
                        filtered.sort((a, b) => {{
                            // Special handling for Password Age (numeric)
                            if (column === 'Password Age (days)' || column === 'Logon Age (days)') {{
                                const aValue = parseInt(a[column]) || 0;
                                const bValue = parseInt(b[column]) || 0;
                                return (aValue - bValue) * direction;
                            }}
                            
                            // Special handling for UserName (SAMAccountName)
                            if (column === 'SAMAccountName') {{
                                const aValue = (a.SAMAccountName || a.UserName || '').toLowerCase();
                                const bValue = (b.SAMAccountName || b.UserName || '').toLowerCase();
                                if (aValue < bValue) return -1 * direction;
                                if (aValue > bValue) return 1 * direction;
                                return 0;
                            }}
                            
                            // Normal string comparison
                            const aValue = (a[column] || '').toString().toLowerCase();
                            const bValue = (b[column] || '').toString().toLowerCase();
                            
                            if (aValue < bValue) return -1 * direction;
                            if (aValue > bValue) return 1 * direction;
                            return 0;
                        }});
                    }}
                    
                    return filtered;
                }},
                
                
                paginatedUsers() {{
                    const start = (this.userPage - 1) * this.itemsPerPage;
                    const end = start + this.itemsPerPage;
                    return this.filteredUsers.slice(start, end);
                }},
                
                paginatedComputers() {{
                    const start = (this.computerPage - 1) * this.itemsPerPage;
                    const end = start + this.itemsPerPage;
                    return this.filteredComputers.slice(start, end);
                }},
                
                filteredCertTemplates() {{
                    let filtered = this.certTemplates;
                    
                    // Apply vulnerability filter
                    if (this.certTemplateFilter === 'vulnerable') {{
                        filtered = filtered.filter(t => t['ESC Vulnerabilities'] && t['ESC Vulnerabilities'] !== 'None' && t['ESC Vulnerabilities'].trim() !== '');
                    }} else if (this.certTemplateFilter === 'non-vulnerable') {{
                        filtered = filtered.filter(t => !t['ESC Vulnerabilities'] || t['ESC Vulnerabilities'] === 'None' || t['ESC Vulnerabilities'].trim() === '');
                    }}
                    
                    // Apply risk level filter (case-insensitive)
                    if (this.certTemplateRiskFilter === 'risk-gt-none') {{
                        filtered = filtered.filter(t => {{
                            const riskLevel = (t['Risk Level'] || '').toUpperCase();
                            return riskLevel !== '' && riskLevel !== 'NONE';
                        }});
                    }} else if (this.certTemplateRiskFilter !== 'all') {{
                        filtered = filtered.filter(t => {{
                            const riskLevel = (t['Risk Level'] || '').toUpperCase();
                            return riskLevel === this.certTemplateRiskFilter;
                        }});
                    }}
                    
                    // Apply sorting
                    if (this.certTemplateSortColumn) {{
                        const direction = this.certTemplateSortDirection === 'asc' ? 1 : -1;
                        const column = this.certTemplateSortColumn;
                        
                        filtered.sort((a, b) => {{
                            // Special handling for Risk Level
                            if (column === 'Risk Level') {{
                                const riskPriority = {{
                                    'CRITICAL': 0,
                                    'HIGH': 1,
                                    'MEDIUM': 2,
                                    'Medium': 2,
                                    'LOW': 3,
                                    'Low': 3,
                                    'None': 4
                                }};
                                const aPriority = riskPriority[a[column]] ?? 999;
                                const bPriority = riskPriority[b[column]] ?? 999;
                                return (aPriority - bPriority) * direction;
                            }}
                            
                            // Normal string comparison
                            const aValue = (a[column] || '').toString().toLowerCase();
                            const bValue = (b[column] || '').toString().toLowerCase();
                            
                            if (aValue < bValue) return -1 * direction;
                            if (aValue > bValue) return 1 * direction;
                            return 0;
                        }});
                    }}
                    
                    return filtered;
                }},
                
                paginatedCertTemplates() {{
                    const start = (this.certTemplatePage - 1) * this.itemsPerPage;
                    const end = start + this.itemsPerPage;
                    return this.filteredCertTemplates.slice(start, end);
                }},
                
                paginatedKerberoast() {{
                    let filtered = this.kerberoastable;
                    
                    // Apply sorting
                    if (this.kerberoastSortColumn) {{
                        const direction = this.kerberoastSortDirection === 'asc' ? 1 : -1;
                        const column = this.kerberoastSortColumn;
                        
                        filtered = [...filtered].sort((a, b) => {{
                            // Special handling for Password Age (numeric)
                            if (column === 'Password Age (days)') {{
                                const aValue = parseInt(a[column]) || 0;
                                const bValue = parseInt(b[column]) || 0;
                                return (aValue - bValue) * direction;
                            }}
                            
                            // Special handling for User (SAM Account Name)
                            if (column === 'SAM Account Name') {{
                                const aValue = (a['SAM Account Name'] || '').toLowerCase();
                                const bValue = (b['SAM Account Name'] || '').toLowerCase();
                                if (aValue < bValue) return -1 * direction;
                                if (aValue > bValue) return 1 * direction;
                                return 0;
                            }}
                            
                            // Normal string comparison
                            const aValue = (a[column] || '').toString().toLowerCase();
                            const bValue = (b[column] || '').toString().toLowerCase();
                            
                            if (aValue < bValue) return -1 * direction;
                            if (aValue > bValue) return 1 * direction;
                            return 0;
                        }});
                    }}
                    
                    const start = (this.kerberoastPage - 1) * this.itemsPerPage;
                    const end = start + this.itemsPerPage;
                    return filtered.slice(start, end);
                }},
                
                paginatedAsrep() {{
                    let filtered = this.asreproastable;
                    
                    // Apply sorting
                    if (this.asrepSortColumn) {{
                        const direction = this.asrepSortDirection === 'asc' ? 1 : -1;
                        const column = this.asrepSortColumn;
                        
                        filtered = [...filtered].sort((a, b) => {{
                            // Special handling for Password Age (numeric)
                            if (column === 'Password Age (days)') {{
                                const aValue = parseInt(a[column]) || 0;
                                const bValue = parseInt(b[column]) || 0;
                                return (aValue - bValue) * direction;
                            }}
                            
                            // Special handling for User (SAM Account Name)
                            if (column === 'SAM Account Name') {{
                                const aValue = (a['SAM Account Name'] || '').toLowerCase();
                                const bValue = (b['SAM Account Name'] || '').toLowerCase();
                                if (aValue < bValue) return -1 * direction;
                                if (aValue > bValue) return 1 * direction;
                                return 0;
                            }}
                            
                            // Normal string comparison
                            const aValue = (a[column] || '').toString().toLowerCase();
                            const bValue = (b[column] || '').toString().toLowerCase();
                            
                            if (aValue < bValue) return -1 * direction;
                            if (aValue > bValue) return 1 * direction;
                            return 0;
                        }});
                    }}
                    
                    const start = (this.asrepPage - 1) * this.itemsPerPage;
                    const end = start + this.itemsPerPage;
                    return filtered.slice(start, end);
                }},
                
                paginatedLaps() {{
                    let filtered = this.lapsReadable;
                    
                    // Apply sorting
                    if (this.lapsSortColumn) {{
                        const direction = this.lapsSortDirection === 'asc' ? 1 : -1;
                        const column = this.lapsSortColumn;
                        
                        filtered = [...filtered].sort((a, b) => {{
                            // Normal string comparison
                            const aValue = (a[column] || '').toString().toLowerCase();
                            const bValue = (b[column] || '').toString().toLowerCase();
                            
                            if (aValue < bValue) return -1 * direction;
                            if (aValue > bValue) return 1 * direction;
                            return 0;
                        }});
                    }}
                    
                    const start = (this.lapsPage - 1) * this.itemsPerPage;
                    const end = start + this.itemsPerPage;
                    return filtered.slice(start, end);
                }},
                
                paginatedVulnCertTemplates() {{
                    const start = (this.vulnCertTemplatePage - 1) * this.itemsPerPage;
                    const end = start + this.itemsPerPage;
                    return this.vulnerableCertTemplates.slice(start, end);
                }},
                
                paginatedCleartextPasswords() {{
                    let filtered = this.usersWithPasswordsInInfo;
                    
                    // Apply sorting
                    if (this.cleartextSortColumn) {{
                        const direction = this.cleartextSortDirection === 'asc' ? 1 : -1;
                        const column = this.cleartextSortColumn;
                        
                        filtered.sort((a, b) => {{
                            const aValue = (a[column] || '').toString().toLowerCase();
                            const bValue = (b[column] || '').toString().toLowerCase();
                            
                            if (aValue < bValue) return -1 * direction;
                            if (aValue > bValue) return 1 * direction;
                            return 0;
                        }});
                    }}
                    
                    const start = (this.cleartextPage - 1) * this.itemsPerPage;
                    const end = start + this.itemsPerPage;
                    return filtered.slice(start, end);
                }},
                
                filteredComputers() {{
                    let filtered = [...this.computers];
                    
                    // Apply search
                    if (this.computerSearch) {{
                        const search = this.computerSearch.toLowerCase();
                        filtered = filtered.filter(c => 
                            (c.Name && c.Name.toLowerCase().includes(search)) ||
                            (c.DNSHostName && c.DNSHostName.toLowerCase().includes(search)) ||
                            (c.IPv4Address && c.IPv4Address.toLowerCase().includes(search)) ||
                            (c['Operating System'] && c['Operating System'].toLowerCase().includes(search))
                        );
                    }}
                    
                    // Apply filter
                    switch (this.computerFilter) {{
                        case 'enabled':
                            filtered = filtered.filter(c => c.Enabled === 'True' || c.Enabled === 'TRUE');
                            break;
                        case 'disabled':
                            filtered = filtered.filter(c => c.Enabled === 'False' || c.Enabled === 'FALSE' || !c.Enabled);
                            break;
                        case 'servers':
                            filtered = filtered.filter(c => c['Operating System'] && c['Operating System'].toLowerCase().includes('server'));
                            break;
                        case 'workstations':
                            filtered = filtered.filter(c => c['Operating System'] && !c['Operating System'].toLowerCase().includes('server') && c['Operating System'] !== '');
                            break;
                        case 'dormant':
                            filtered = filtered.filter(c => {{
                                const logonAge = parseInt(c['Logon Age (days)']);
                                return !isNaN(logonAge) && logonAge > 90;
                            }});
                            break;
                        case 'old_password':
                            filtered = filtered.filter(c => {{
                                const pwdAge = parseInt(c['Password Age (days)']);
                                return !isNaN(pwdAge) && pwdAge > 180;
                            }});
                            break;
                        case 'delegated':
                            filtered = filtered.filter(c => c['Delegation Type'] && c['Delegation Type'] !== '' && c['Delegation Type'] !== 'None');
                            break;
                    }}
                    
                    // Apply sorting
                    if (this.computerSortColumn) {{
                        const direction = this.computerSortDirection === 'asc' ? 1 : -1;
                        const column = this.computerSortColumn;
                        
                        filtered.sort((a, b) => {{
                            // Special handling for Password Age and Logon Age (numeric)
                            if (column === 'Password Age (days)' || column === 'Logon Age (days)') {{
                                const aValue = parseInt(a[column]) || 0;
                                const bValue = parseInt(b[column]) || 0;
                                return (aValue - bValue) * direction;
                            }}
                            
                            // Normal string comparison
                            const aValue = (a[column] || '').toString().toLowerCase();
                            const bValue = (b[column] || '').toString().toLowerCase();
                            
                            if (aValue < bValue) return -1 * direction;
                            if (aValue > bValue) return 1 * direction;
                            return 0;
                        }});
                    }}
                    
                    return filtered;
                }}
            }},
            methods: {{
                scrollToSecurityFindings() {{
                    // Switch to overview tab and scroll to security findings
                    this.activeTab = 'overview';
                    this.$nextTick(() => {{
                        const element = document.getElementById('security-findings-section');
                        if (element) {{
                            const elementPosition = element.getBoundingClientRect().top + window.pageYOffset;
                            // Calculate actual offset from sticky elements
                            const header = document.querySelector('header');
                            const nav = document.querySelector('nav');
                            const offset = (header?.offsetHeight || 0) + (nav?.offsetHeight || 0) + 10;
                            window.scrollTo({{
                                top: elementPosition - offset,
                                behavior: 'smooth'
                            }});
                        }} else {{
                            // Fallback: just scroll to top
                            window.scrollTo({{
                                top: 0,
                                behavior: 'smooth'
                            }});
                        }}
                    }});
                }},
                handleTabClick(tabId) {{
                    // If clicking on overview tab, scroll to security findings
                    if (tabId === 'overview') {{
                        this.scrollToSecurityFindings();
                    }} else {{
                        this.activeTab = tabId;
                    }}
                }},
                navigateToSection(tab, sectionId) {{
                    this.activeTab = tab;
                    this.$nextTick(() => {{
                        const element = document.getElementById(sectionId);
                        if (element) {{
                            // Get the element's position
                            const elementPosition = element.getBoundingClientRect().top + window.pageYOffset;
                            // Calculate actual offset from sticky elements (header + nav)
                            const header = document.querySelector('header');
                            const nav = document.querySelector('nav');
                            const offset = (header?.offsetHeight || 0) + (nav?.offsetHeight || 0) + 10;
                            const scrollToPosition = elementPosition - offset;
                            
                            // Smooth scroll to the adjusted position
                            window.scrollTo({{
                                top: scrollToPosition,
                                behavior: 'smooth'
                            }});
                        }}
                    }});
                }},
                getRiskBorderClass(risk) {{
                    const riskLower = (risk || '').toLowerCase();
                    return {{
                        'border-red-500 bg-red-50 dark:bg-red-900/10': riskLower === 'critical',
                        'border-orange-500 bg-orange-50 dark:bg-orange-900/10': riskLower === 'high',
                        'border-yellow-500 bg-yellow-50 dark:bg-yellow-900/10': riskLower === 'medium',
                        'border-gray-300 bg-gray-50 dark:bg-gray-800': riskLower === 'low' || riskLower === 'none'
                    }};
                }},
                
                getRiskLevel(item) {{
                    // Determine risk for kerberoastable users
                    const pwdAge = parseInt(item['Password Age (days)']);
                    if (pwdAge > 365) return 'HIGH';
                    if (pwdAge > 180) return 'MEDIUM';
                    return 'LOW';
                }},
                
                checkCISCompliance(policy) {{
                    if (!policy || !policy['CIS Benchmark 2024-25'] || policy['CIS Benchmark 2024-25'] === 'N/A' || policy['CIS Benchmark 2024-25'] === '-') {{
                        return 'neutral'; // No CIS benchmark defined
                    }}
                    
                    const currentValue = policy['Current Value'];
                    const cisValue = policy['CIS Benchmark 2024-25'];
                    const policyName = policy.Policy || '';
                    
                    // Enforce password history
                    if (policyName.includes('Enforce password history')) {{
                        const current = parseInt(currentValue);
                        return current >= 24 ? 'pass' : 'fail';
                    }}
                    
                    // Maximum password age
                    if (policyName.includes('Maximum password age')) {{
                        const current = parseInt(currentValue);
                        return (current >= 1 && current <= 365) ? 'pass' : 'fail';
                    }}
                    
                    // Minimum password age
                    if (policyName.includes('Minimum password age')) {{
                        const current = parseInt(currentValue);
                        return current >= 1 ? 'pass' : 'fail';
                    }}
                    
                    // Minimum password length
                    if (policyName.includes('Minimum password length')) {{
                        const current = parseInt(currentValue);
                        return current >= 14 ? 'pass' : 'fail';
                    }}
                    
                    // Password complexity
                    if (policyName.includes('complexity')) {{
                        return currentValue === 'TRUE' ? 'pass' : 'fail';
                    }}
                    
                    // Store password using reversible encryption
                    if (policyName.includes('reversible encryption')) {{
                        return currentValue === 'FALSE' ? 'pass' : 'fail';
                    }}
                    
                    // Account lockout duration
                    if (policyName.includes('Account lockout duration')) {{
                        const current = parseInt(currentValue);
                        return current >= 15 ? 'pass' : 'fail';
                    }}
                    
                    // Account lockout threshold
                    if (policyName.includes('Account lockout threshold')) {{
                        const current = parseInt(currentValue);
                        return (current >= 1 && current <= 5) ? 'pass' : 'fail';
                    }}
                    
                    // Reset account lockout counter
                    if (policyName.includes('Reset account lockout counter')) {{
                        const current = parseInt(currentValue);
                        return current >= 15 ? 'pass' : 'fail';
                    }}
                    
                    return 'neutral';
                }},
                
                getCISComplianceClass(policy) {{
                    const compliance = this.checkCISCompliance(policy);
                    if (compliance === 'pass') {{
                        return 'bg-green-50 dark:bg-green-900/20 border-green-300 dark:border-green-700';
                    }} else if (compliance === 'fail') {{
                        return 'bg-red-50 dark:bg-red-900/20 border-red-300 dark:border-red-700';
                    }}
                    return 'bg-gray-50 dark:bg-gray-800 border-gray-200 dark:border-gray-700';
                }},
                
                sortUsers(column) {{
                    if (this.userSortColumn === column) {{
                        this.userSortDirection = this.userSortDirection === 'asc' ? 'desc' : 'asc';
                    }} else {{
                        this.userSortColumn = column;
                        this.userSortDirection = 'asc';
                    }}
                    this.userPage = 1;
                }},
                
                sortComputers(column) {{
                    if (this.computerSortColumn === column) {{
                        this.computerSortDirection = this.computerSortDirection === 'asc' ? 'desc' : 'asc';
                    }} else {{
                        this.computerSortColumn = column;
                        this.computerSortDirection = 'asc';
                    }}
                    this.computerPage = 1;
                }},
                
                sortVulnCertTemplates(column) {{
                    if (this.vulnCertTemplateSortColumn === column) {{
                        this.vulnCertTemplateSortDirection = this.vulnCertTemplateSortDirection === 'asc' ? 'desc' : 'asc';
                    }} else {{
                        this.vulnCertTemplateSortColumn = column;
                        this.vulnCertTemplateSortDirection = 'asc';
                    }}
                    this.vulnCertTemplatePage = 1; // Reset to first page when sorting
                }},
                
                sortKerberoast(column) {{
                    if (this.kerberoastSortColumn === column) {{
                        this.kerberoastSortDirection = this.kerberoastSortDirection === 'asc' ? 'desc' : 'asc';
                    }} else {{
                        this.kerberoastSortColumn = column;
                        this.kerberoastSortDirection = 'asc';
                    }}
                    this.kerberoastPage = 1;
                }},
                
                sortAsrep(column) {{
                    if (this.asrepSortColumn === column) {{
                        this.asrepSortDirection = this.asrepSortDirection === 'asc' ? 'desc' : 'asc';
                    }} else {{
                        this.asrepSortColumn = column;
                        this.asrepSortDirection = 'asc';
                    }}
                    this.asrepPage = 1;
                }},
                
                sortCleartext(column) {{
                    if (this.cleartextSortColumn === column) {{
                        this.cleartextSortDirection = this.cleartextSortDirection === 'asc' ? 'desc' : 'asc';
                    }} else {{
                        this.cleartextSortColumn = column;
                        this.cleartextSortDirection = 'asc';
                    }}
                    this.cleartextPage = 1; // Reset to first page when sorting
                }},
                
                sortLaps(column) {{
                    if (this.lapsSortColumn === column) {{
                        this.lapsSortDirection = this.lapsSortDirection === 'asc' ? 'desc' : 'asc';
                    }} else {{
                        this.lapsSortColumn = column;
                        this.lapsSortDirection = 'asc';
                    }}
                    this.lapsPage = 1;
                }},
                
                sortProtectedGroups(column) {{
                    if (this.protectedGroupsSortColumn === column) {{
                        this.protectedGroupsSortDirection = this.protectedGroupsSortDirection === 'asc' ? 'desc' : 'asc';
                    }} else {{
                        this.protectedGroupsSortColumn = column;
                        this.protectedGroupsSortDirection = 'asc';
                    }}
                    this.protectedGroupsCurrentPage = 1; // Reset to first page when sorting
                }},
                
                protectedGroupsNextPage() {{
                    if (this.protectedGroupsCurrentPage < this.protectedGroupsTotalPages) {{
                        this.protectedGroupsCurrentPage++;
                    }}
                }},
                
                protectedGroupsPrevPage() {{
                    if (this.protectedGroupsCurrentPage > 1) {{
                        this.protectedGroupsCurrentPage--;
                    }}
                }},
                
                protectedGroupsGoToPage(page) {{
                    if (page >= 1 && page <= this.protectedGroupsTotalPages) {{
                        this.protectedGroupsCurrentPage = page;
                    }}
                }},
                
                sortDelegation(column) {{
                    if (this.delegationSortColumn === column) {{
                        this.delegationSortDirection = this.delegationSortDirection === 'asc' ? 'desc' : 'asc';
                    }} else {{
                        this.delegationSortColumn = column;
                        this.delegationSortDirection = 'asc';
                    }}
                }},
                
                sortSIDHistory(column) {{
                    if (this.sidHistorySortColumn === column) {{
                        this.sidHistorySortDirection = this.sidHistorySortDirection === 'asc' ? 'desc' : 'asc';
                    }} else {{
                        this.sidHistorySortColumn = column;
                        this.sidHistorySortDirection = 'asc';
                    }}
                }},
                
                sortForeignPrincipals(column) {{
                    if (this.foreignPrincipalsSortColumn === column) {{
                        this.foreignPrincipalsSortDirection = this.foreignPrincipalsSortDirection === 'asc' ? 'desc' : 'asc';
                    }} else {{
                        this.foreignPrincipalsSortColumn = column;
                        this.foreignPrincipalsSortDirection = 'asc';
                    }}
                }},
                
                sortGMSAVuln(column) {{
                    if (this.gmsaVulnSortColumn === column) {{
                        this.gmsaVulnSortDirection = this.gmsaVulnSortDirection === 'asc' ? 'desc' : 'asc';
                    }} else {{
                        this.gmsaVulnSortColumn = column;
                        this.gmsaVulnSortDirection = 'asc';
                    }}
                }},
                
                sortLegacyOS(column) {{
                    if (this.legacyOsSortColumn === column) {{
                        this.legacyOsSortDirection = this.legacyOsSortDirection === 'asc' ? 'desc' : 'asc';
                    }} else {{
                        this.legacyOsSortColumn = column;
                        this.legacyOsSortDirection = 'asc';
                    }}
                }},
                
                initCharts() {{
                    // User Status Chart - Comprehensive Overview
                    const userStatusCtx = document.getElementById('userStatusChart');
                    if (userStatusCtx) {{
                        new Chart(userStatusCtx, {{
                            type: 'bar',
                            data: {{
                                labels: [
                                    'Enabled', 
                                    'Disabled', 
                                    'Privileged', 
                                    'Dormant', 
                                    'Never Logged In',
                                    'Pwd Never Expires', 
                                    'Must Change Pwd',
                                    'Cannot Change Pwd'
                                ],
                                datasets: [{{
                                    label: 'User Accounts',
                                    data: [
                                        this.enabledUsers.length,
                                        this.users.length - this.enabledUsers.length,
                                        this.privilegedUsers.length,
                                        this.dormantUsers.length,
                                        this.neverLoggedIn.length,
                                        this.passwordNeverExpires.length,
                                        this.mustChangePassword.length,
                                        this.cannotChangePassword.length
                                    ],
                                    backgroundColor: [
                                        '#10b981', // Enabled - green
                                        '#6b7280', // Disabled - gray
                                        '#f59e0b', // Privileged - amber
                                        '#8b5cf6', // Dormant - purple
                                        '#06b6d4', // Never Logged In - cyan
                                        '#fbbf24', // Pwd Never Expires - yellow
                                        '#ef4444', // Must Change Pwd - red
                                        '#ec4899'  // Cannot Change Pwd - pink
                                    ]
                                }}]
                            }},
                            options: {{
                                responsive: true,
                                maintainAspectRatio: true,
                                indexAxis: 'y',
                                onClick: (event, activeElements) => {{
                                    if (activeElements.length > 0) {{
                                        const index = activeElements[0].index;
                                        const filterMap = ['enabled', 'disabled', 'privileged', 'dormant', 'never_logged', 'never_expires', 'must_change', 'cannot_change'];
                                        this.activeTab = 'users';
                                        this.userFilter = filterMap[index];
                                    }}
                                }},
                                plugins: {{
                                    legend: {{
                                        display: false
                                    }},
                                    tooltip: {{
                                        callbacks: {{
                                            label: function(context) {{
                                                const total = csvData.Users.length;
                                                const value = context.parsed.x;
                                                const percentage = ((value / total) * 100).toFixed(1);
                                                return value + ' users (' + percentage + '%)';
                                            }}
                                        }}
                                    }}
                                }},
                                scales: {{
                                    x: {{
                                        type: 'logarithmic',
                                        min: 1,
                                        ticks: {{
                                            precision: 0,
                                            callback: function(value, index, values) {{
                                                // Show major ticks: 1, 10, 100, 1000, etc.
                                                if (value === 1 || value === 10 || value === 100 || value === 1000 || value === 10000) {{
                                                    return value;
                                                }}
                                                return null;
                                            }}
                                        }}
                                    }}
                                }}
                            }}
                        }});
                    }}
                }},
                
                sortCertTemplates(column) {{
                    // Toggle sort direction if same column, otherwise set to ascending
                    if (this.certTemplateSortColumn === column) {{
                        this.certTemplateSortDirection = this.certTemplateSortDirection === 'asc' ? 'desc' : 'asc';
                    }} else {{
                        this.certTemplateSortColumn = column;
                        this.certTemplateSortDirection = 'asc';
                    }}
                    // Reset to first page when sorting
                    this.certTemplatePage = 1;
                }},
                
                sortCertTemplatesByRisk() {{
                    // Use the new sorting mechanism
                    this.certTemplateSortColumn = 'Risk Level';
                    this.certTemplateSortDirection = 'asc';
                    this.certTemplatePage = 1;
                }},
                
                initTrustGraph() {{
                    if (this.trusts.length === 0) return;
                    
                    const container = document.getElementById('trustGraph');
                    if (!container) return;
                    
                    // Get source domain name from Domain data
                    const sourceDomainName = this.domain.length > 0 && this.domain.find(d => d.Category === 'Name') 
                        ? this.domain.find(d => d.Category === 'Name').Value.toLowerCase() 
                        : null;
                    
                    // Helper function to extract domain from Distinguished Name
                    const extractDomain = (dn) => {{
                        if (!dn) return 'Unknown';
                        const dcParts = dn.match(/DC=([^,]+)/g);
                        if (dcParts && dcParts.length > 0) {{
                            return dcParts.map(dc => dc.replace('DC=', '')).join('.').toLowerCase();
                        }}
                        return 'Unknown';
                    }};
                    
                    // Calculate user/computer counts per domain
                    const domainStats = {{}};
                    this.users.forEach(u => {{
                        const domain = extractDomain(u['Distinguished Name'] || u.DistinguishedName);
                        if (domain && domain !== 'unknown') {{
                            if (!domainStats[domain]) domainStats[domain] = {{ users: 0, computers: 0 }};
                            domainStats[domain].users++;
                        }}
                    }});
                    this.computers.forEach(c => {{
                        const domain = extractDomain(c['Distinguished Name'] || c.DistinguishedName);
                        if (domain && domain !== 'unknown') {{
                            if (!domainStats[domain]) domainStats[domain] = {{ users: 0, computers: 0 }};
                            domainStats[domain].computers++;
                        }}
                    }});
                    
                    // Build nodes and edges (filter out domains with no data)
                    const nodes = [];
                    const edges = [];
                    const nodeSet = new Set();
                    const domainNodes = new Set();
                    
                    this.trusts.forEach((trust, idx) => {{
                        const source = trust['Source Domain'] || 'Unknown';
                        const target = trust['Target Domain'] || 'Unknown';
                        
                        if (!nodeSet.has(source)) {{
                            nodeSet.add(source);
                            domainNodes.add(source);
                            const isSourceDomain = sourceDomainName && source.toLowerCase() === sourceDomainName;
                            nodes.push({{
                                id: source,
                                label: source,
                                shape: 'box',
                                color: {{ background: '#3b82f6', border: '#1e40af' }},
                                font: {{ color: '#ffffff', size: 14, bold: true }},
                                margin: 10,
                                size: 30
                            }});
                        }}
                        
                        if (!nodeSet.has(target)) {{
                            nodeSet.add(target);
                            domainNodes.add(target);
                            const isSourceDomain = sourceDomainName && target.toLowerCase() === sourceDomainName;
                            nodes.push({{
                                id: target,
                                label: target,
                                shape: 'box',
                                color: {{ background: isSourceDomain ? '#3b82f6' : '#10b981', border: isSourceDomain ? '#1e40af' : '#047857' }},
                                font: {{ color: '#ffffff', size: 14, bold: true }},
                                margin: 10,
                                size: 30
                            }});
                        }}
                        
                        {{
                            edges.push({{
                                from: source,
                                to: target,
                                arrows: 'to',
                                label: trust['Trust Direction'],
                                font: {{ align: 'middle' }},
                                width: 2
                            }});
                        }}
                    }});
                    
                    // Add user and computer count nodes only for the source domain
                    domainNodes.forEach(domain => {{
                        const isSourceDomain = sourceDomainName && domain.toLowerCase() === sourceDomainName;
                        if (!isSourceDomain) return; // Skip non-source domains
                        
                        const stats = domainStats[domain.toLowerCase()] || {{ users: 0, computers: 0 }};
                        
                        // Add user count node
                        const userNodeId = `${{domain}}_users`;
                        nodes.push({{
                            id: userNodeId,
                            label: `Users\\n${{stats.users}}`,
                            shape: 'circle',
                            color: {{ background: '#8b5cf6', border: '#6d28d9' }},
                            font: {{ color: '#ffffff', size: 12 }},
                            size: 25
                        }});
                        edges.push({{
                            from: domain,
                            to: userNodeId,
                            arrows: 'to',
                            dashes: true,
                            color: {{ color: '#8b5cf6' }},
                            width: 1
                        }});
                        
                        // Add computer count node
                        const computerNodeId = `${{domain}}_computers`;
                        nodes.push({{
                            id: computerNodeId,
                            label: `Computers\\n${{stats.computers}}`,
                            shape: 'circle',
                            color: {{ background: '#f59e0b', border: '#d97706' }},
                            font: {{ color: '#ffffff', size: 12 }},
                            size: 25
                        }});
                        edges.push({{
                            from: domain,
                            to: computerNodeId,
                            arrows: 'to',
                            dashes: true,
                            color: {{ color: '#f59e0b' }},
                            width: 1
                        }});
                    }});
                    
                    const data = {{ nodes: new vis.DataSet(nodes), edges: new vis.DataSet(edges) }};
                    const options = {{
                        physics: {{
                            enabled: true,
                            barnesHut: {{
                                gravitationalConstant: -10000,
                                springLength: 250,
                                avoidOverlap: 0.5
                            }},
                            stabilization: {{
                                iterations: 200
                            }}
                        }},
                        interaction: {{
                            hover: false,
                            tooltipDelay: 0
                        }},
                        edges: {{
                            smooth: {{
                                type: 'continuous'
                            }}
                        }}
                    }};
                    
                    const network = new vis.Network(container, data, options);
                    
                    network.on('click', (params) => {{
                        if (params.nodes.length > 0) {{
                            const domain = params.nodes[0];
                            console.log('Clicked domain:', domain);
                        }}
                    }});
                }}
            }},
            mounted() {{
                // Set dark mode on body immediately
                document.body.classList.add('dark');
                
                // Calculate and set header height for sticky navigation
                const updateHeaderHeight = () => {{
                    const header = document.querySelector('header');
                    if (header) {{
                        const height = header.offsetHeight;
                        document.documentElement.style.setProperty('--header-height', `${{height}}px`);
                    }}
                }};
                
                // Update header height on mount and window resize
                updateHeaderHeight();
                window.addEventListener('resize', updateHeaderHeight);
                
                this.$nextTick(() => {{
                    this.initCharts();
                    this.initTrustGraph();
                    this.sortCertTemplatesByRisk();
                    
                    // Update tab counts
                    this.tabs.find(t => t.id === 'findings').count = this.criticalFindings.length;
                    
                    // Recalculate header height after content loads
                    updateHeaderHeight();
                }});
            }},
            watch: {{
                activeTab(newTab, oldTab) {{
                    // Reinitialize charts when switching to overview tab
                    if (newTab === 'overview') {{
                        this.$nextTick(() => {{
                            this.initCharts();
                            this.initTrustGraph();
                        }});
                    }}
                }}
            }}
        }}).mount('#app');
        
            // Verify Vue initialized correctly
            setTimeout(() => {{
                const appElement = document.getElementById('app');
                if (appElement && appElement.textContent.includes('{{{{')) {{
                    console.error('Vue templating failed - templates not rendered');
                    alert('Dashboard failed to load properly. Please ensure JavaScript is enabled and try refreshing the page.');
                }}
            }}, 2000);
        }} catch (error) {{
            console.error('Failed to initialize dashboard:', error);
            document.getElementById('app').innerHTML = `
                <div class="fixed inset-0 flex items-center justify-center bg-gray-100">
                    <div class="bg-white p-8 rounded-lg shadow-lg max-w-md">
                        <h2 class="text-2xl font-bold text-red-600 mb-4">
                            <i class="fas fa-exclamation-triangle"></i> Dashboard Load Error
                        </h2>
                        <p class="text-gray-700 mb-4">
                            The dashboard failed to initialize. This may be due to:
                        </p>
                        <ul class="list-disc list-inside text-gray-600 mb-4">
                            <li>Blocked JavaScript or CDN resources</li>
                            <li>Browser compatibility issues</li>
                            <li>Corrupted dashboard file</li>
                        </ul>
                        <p class="text-sm text-gray-500">
                            Error: ${{error.message}}
                        </p>
                    </div>
                </div>
            `;
        }}
    </script>
</body>
</html>
"""
        
        # Write to file
        with open(self.output_file, 'w', encoding='utf-8') as f:
            f.write(html_content)
        
        print(f"[INFO] [+] Dashboard generated: {self.output_file}")
        return True


def generate_dashboard(csv_directory: str, output_file: str = None):
    """Generate HTML dashboard from CSV directory."""
    generator = DashboardGenerator(csv_directory, output_file)
    
    if not generator.load_csv_data():
        print("[!] No CSV data found or error loading CSVs")
        return False
    
    return generator.generate_html()


if __name__ == "__main__":
    import sys
    
    if len(sys.argv) < 2:
        print("Usage: python3 dashboard_generator.py <csv_directory> [output_file]")
        sys.exit(1)
    
    csv_dir = sys.argv[1]
    output = sys.argv[2] if len(sys.argv) > 2 else None
    
    generate_dashboard(csv_dir, output)
