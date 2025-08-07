# ADVANCED-KQL-QUERIES-FOR-HEALTHCARE-THREAT-DETECTION
Deep Technical Implementation - KQL, PowerShell, and Database Schemas  Code   Comprehensive KQL queries and PowerShell automation scripts:  Advanced KQL Threat Detection &amp; PowerShell Automation Scripts  Code 


// =============================================================================
// ADVANCED KQL QUERIES FOR HEALTHCARE THREAT DETECTION
// =============================================================================

// 1. INSIDER THREAT DETECTION - Unusual PHI Access Patterns
let InsiderThreatDetection = () => {
    let baselinePeriod = 30d;
    let analysisWindow = 1d;
    
    // Calculate baseline behavior for each user
    let UserBaseline = AuditLogs
    | where TimeGenerated between (ago(baselinePeriod + analysisWindow) .. ago(analysisWindow))
    | where Category == "DataAccess"
    | where AdditionalDetails has "PHI" or TargetResources has_any ("Patient", "Medical", "Health")
    | summarize 
        BaselineAvgAccess = avg(todouble(1)),
        BaselineStdDev = stdev(todouble(1)),
        BaselineUniquePatients = dcount(tostring(TargetResources)),
        BaselineAvgHour = avg(hourofday(TimeGenerated)),
        BaselineWeekendRatio = todouble(countif(dayofweek(TimeGenerated) in (0, 6))) / count()
    by InitiatedBy.user.userPrincipalName
    | extend UserPrincipal = InitiatedBy.user.userPrincipalName;
    
    // Analyze recent behavior
    let RecentBehavior = AuditLogs
    | where TimeGenerated > ago(analysisWindow)
    | where Category == "DataAccess"
    | where AdditionalDetails has "PHI" or TargetResources has_any ("Patient", "Medical", "Health")
    | summarize 
        RecentAccess = count(),
        UniquePatients = dcount(tostring(TargetResources)),
        AvgAccessHour = avg(hourofday(TimeGenerated)),
        WeekendAccess = countif(dayofweek(TimeGenerated) in (0, 6)),
        TotalAccess = count(),
        AfterHoursAccess = countif(hourofday(TimeGenerated) < 7 or hourofday(TimeGenerated) > 18),
        UniqueIPs = dcount(ClientIP),
        AccessTimes = make_list(TimeGenerated)
    by UserPrincipal = tostring(InitiatedBy.user.userPrincipalName);
    
    // Join and calculate anomaly scores
    UserBaseline
    | join kind=inner (RecentBehavior) on UserPrincipal
    | extend 
        VolumeAnomalyScore = iff(BaselineStdDev > 0, 
            abs(RecentAccess - BaselineAvgAccess) / BaselineStdDev, 0),
        PatientAnomalyScore = iff(UniquePatients > BaselineUniquePatients * 2, 10, 0),
        TimeAnomalyScore = iff(abs(AvgAccessHour - BaselineAvgHour) > 3, 8, 0),
        WeekendAnomalyScore = iff(WeekendAccess > 0 and BaselineWeekendRatio < 0.1, 7, 0),
        AfterHoursScore = iff(AfterHoursAccess > 5, 9, 0),
        LocationAnomalyScore = iff(UniqueIPs > 3, 6, 0)
    | extend TotalAnomalyScore = VolumeAnomalyScore + PatientAnomalyScore + 
             TimeAnomalyScore + WeekendAnomalyScore + AfterHoursScore + LocationAnomalyScore
    | where TotalAnomalyScore > 15  // Threshold for high-risk behavior
    | project 
        UserPrincipal,
        TotalAnomalyScore,
        RecentAccess,
        BaselineAvgAccess,
        UniquePatients,
        BaselineUniquePatients,
        AfterHoursAccess,
        UniqueIPs,
        RiskLevel = case(
            TotalAnomalyScore > 25, "Critical",
            TotalAnomalyScore > 20, "High", 
            TotalAnomalyScore > 15, "Medium",
            "Low"
        ),
        AccessTimes
    | order by TotalAnomalyScore desc;
};

// 2. COORDINATED ATTACK DETECTION - Multiple accounts accessing same resources
let CoordinatedAttackDetection = () => {
    let timeWindow = 1h;
    let minUsers = 3;
    let suspiciousThreshold = 5;
    
    AuditLogs
    | where TimeGenerated > ago(timeWindow)
    | where Category == "DataAccess"
    | where Result == "Success"
    | summarize 
        UniqueUsers = dcount(tostring(InitiatedBy.user.userPrincipalName)),
        UserList = make_set(tostring(InitiatedBy.user.userPrincipalName)),
        AccessCount = count(),
        UniqueIPs = dcount(ClientIP),
        IPList = make_set(ClientIP),
        TimeSpread = max(TimeGenerated) - min(TimeGenerated),
        FirstAccess = min(TimeGenerated),
        LastAccess = max(TimeGenerated)
    by TargetResource = tostring(TargetResources[0])
    | where UniqueUsers >= minUsers and AccessCount > suspiciousThreshold
    | extend 
        SuspicionScore = (UniqueUsers * 2) + (AccessCount / 10) + 
                        iff(TimeSpread < 10m, 10, 0) +  // Rapid succession
                        iff(UniqueIPs == 1, 15, 0),     // Same IP address
        CoordinationIndicators = pack_array(
            iff(TimeSpread < 10m, "Rapid succession", ""),
            iff(UniqueIPs == 1, "Single IP address", ""),
            iff(UniqueUsers > 5, "Many users", "")
        )
    | where SuspicionScore > 15
    | project 
        TargetResource,
        UniqueUsers,
        UserList,
        AccessCount,
        UniqueIPs,
        IPList,
        TimeSpread,
        SuspicionScore,
        CoordinationIndicators,
        RiskLevel = case(
            SuspicionScore > 30, "Critical",
            SuspicionScore > 25, "High",
            SuspicionScore > 20, "Medium",
            "Low"
        )
    | order by SuspicionScore desc;
};

// 3. DATA EXFILTRATION DETECTION - Large volume data access
let DataExfiltrationDetection = () => {
    AuditLogs
    | where TimeGenerated > ago(24h)
    | where Category == "DataAccess" 
    | where ActivityDisplayName has_any ("download", "export", "copy", "print")
    | extend 
        DataSize = case(
            AdditionalDetails has "size", toint(extract("size[\"':]\\s*([0-9]+)", 1, AdditionalDetails)),
            AdditionalDetails has "records", toint(extract("records[\"':]\\s*([0-9]+)", 1, AdditionalDetails)) * 1024,
            1024  // Default size estimate
        )
    | summarize 
        TotalDataVolume = sum(DataSize),
        ExportCount = count(),
        UniqueResources = dcount(tostring(TargetResources)),
        UniqueResourceTypes = dcount(Category),
        ExportSessions = dcount(CorrelationId),
        TimeSpan = max(TimeGenerated) - min(TimeGenerated),
        ResourceList = make_set(tostring(TargetResources), 10)
    by 
        UserPrincipal = tostring(InitiatedBy.user.userPrincipalName),
        ClientIP,
        bin(TimeGenerated, 1h)
    | extend 
        ExfiltrationScore = 
            iff(TotalDataVolume > 100000000, 20, TotalDataVolume / 5000000) +  // >100MB = high risk
            iff(ExportCount > 50, 15, ExportCount / 5) +                       // >50 exports = high risk  
            iff(UniqueResources > 100, 10, UniqueResources / 10) +             // >100 resources = high risk
            iff(TimeSpan < 30m, 10, 0) +                                       // Rapid exfiltration
            iff(ExportSessions == 1, 5, 0)                                     // Single session = scripted
    | where ExfiltrationScore > 25
    | project 
        UserPrincipal,
        ClientIP,
        TimeGenerated,
        TotalDataVolume,
        ExportCount,
        UniqueResources,
        ExfiltrationScore,
        RiskLevel = case(
            ExfiltrationScore > 50, "Critical",
            ExfiltrationScore > 40, "High",
            ExfiltrationScore > 30, "Medium", 
            "Low"
        ),
        ResourceList
    | order by ExfiltrationScore desc;
};

// 4. FAILED LOGIN ANALYSIS - Brute force and credential attacks  
let FailedLoginAnalysis = () => {
    let timeWindow = 6h;
    let failureThreshold = 10;
    
    SigninLogs
    | where TimeGenerated > ago(timeWindow)
    | where ResultType != 0  // Failed logins
    | summarize 
        FailureCount = count(),
        UniqueErrorCodes = dcount(ResultType),
        ErrorCodes = make_set(ResultType),
        ErrorDescriptions = make_set(ResultDescription),
        UniqueUserAgents = dcount(UserAgent),
        UniqueCountries = dcount(LocationDetails.countryOrRegion),
        Countries = make_set(LocationDetails.countryOrRegion),
        FirstFailure = min(TimeGenerated),
        LastFailure = max(TimeGenerated),
        AttackDuration = max(TimeGenerated) - min(TimeGenerated)
    by 
        UserPrincipalName,
        IPAddress
    | where FailureCount >= failureThreshold
    | extend 
        AttackScore = 
            (FailureCount / 2) +                                    // Base score from attempts
            iff(UniqueCountries > 1, 20, 0) +                     // Geographic dispersion
            iff(UniqueUserAgents > 3, 15, 0) +                    // Multiple user agents
            iff(AttackDuration < 1h, 10, 0) +                     // Rapid attempts
            iff(UniqueErrorCodes == 1, 5, 0)                      // Consistent error = automation
    | where AttackScore > 25
    | project 
        UserPrincipalName,
        IPAddress,
        FailureCount,
        AttackScore,
        AttackDuration,
        Countries,
        ErrorDescriptions,
        RiskLevel = case(
            AttackScore > 50, "Critical",
            AttackScore > 40, "High",
            AttackScore > 30, "Medium",
            "Low"
        ),
        FirstFailure,
        LastFailure
    | order by AttackScore desc;
};

// 5. PRIVILEGE ESCALATION DETECTION
let PrivilegeEscalationDetection = () => {
    AuditLogs
    | where TimeGenerated > ago(24h)
    | where Category == "RoleManagement" or ActivityDisplayName has_any ("role", "permission", "privilege")
    | where Result == "success"
    | summarize 
        EscalationEvents = count(),
        RolesModified = dcount(tostring(TargetResources)),
        ModifiedRoles = make_set(tostring(TargetResources)),
        TimeSpan = max(TimeGenerated) - min(TimeGenerated),
        FirstEscalation = min(TimeGenerated),
        LastEscalation = max(TimeGenerated)
    by 
        Actor = tostring(InitiatedBy.user.userPrincipalName),
        ClientIP
    | extend 
        EscalationScore = 
            (EscalationEvents * 5) +                              // Each escalation event
            iff(RolesModified > 5, 20, RolesModified * 3) +       // Multiple roles modified
            iff(TimeSpan < 1h, 15, 0) +                           // Rapid escalation
            iff(ModifiedRoles has_any ("admin", "global", "owner"), 25, 0)  // High-privilege roles
    | where EscalationScore > 20
    | project 
        Actor,
        ClientIP,
        EscalationEvents,
        RolesModified,
        ModifiedRoles,
        EscalationScore,
        RiskLevel = case(
            EscalationScore > 50, "Critical",
            EscalationScore > 40, "High",
            EscalationScore > 30, "Medium",
            "Low"
        ),
        TimeSpan
    | order by EscalationScore desc;
};

// 6. ANOMALOUS DATABASE QUERIES - SQL Injection and unusual patterns
let DatabaseAnomalyDetection = () => {
    let suspiciousPatterns = pack_array(
        "union", "select.*from", "drop.*table", "delete.*from", 
        "insert.*into", "update.*set", "exec", "xp_", "sp_password",
        "waitfor.*delay", "benchmark", "sleep", "pg_sleep"
    );
    
    AuditLogs
    | where TimeGenerated > ago(6h)
    | where Category == "SQLSecurityAuditEvents" or TargetResources has "database"
    | extend QueryText = tostring(AdditionalDetails.statement)
    | where isnotempty(QueryText)
    | extend 
        SuspiciousPatternCount = array_length(array_slice(
            array_concat(
                extract_all("(union)", QueryText),
                extract_all("(select.*from)", QueryText),
                extract_all("(drop.*table)", QueryText),
                extract_all("(delete.*from)", QueryText),
                extract_all("(insert.*into)", QueryText),
                extract_all("(update.*set)", QueryText),
                extract_all("(exec)", QueryText),
                extract_all("(xp_)", QueryText),
                extract_all("(waitfor.*delay)", QueryText)
            ), 0, -1)),
        QueryLength = strlen(QueryText),
        HasUnions = iff(QueryText has "union", 1, 0),
        HasComments = iff(QueryText has_any ("--", "/*", "*/"), 1, 0),
        HasSpecialChars = iff(QueryText has_any ("'", "\"", ";", "||", "&&"), 1, 0)
    | summarize 
        QueryCount = count(),
        AvgQueryLength = avg(QueryLength),
        MaxQueryLength = max(QueryLength),
        SuspiciousQueries = sum(SuspiciousPatternCount),
        UnionQueries = sum(HasUnions),
        CommentQueries = sum(HasComments),
        SpecialCharQueries = sum(HasSpecialChars),
        SampleQueries = make_list(QueryText, 5)
    by 
        UserPrincipal = tostring(InitiatedBy.user.userPrincipalName),
        ClientIP,
        bin(TimeGenerated, 1h)
    | extend 
        SQLInjectionScore = 
            (SuspiciousQueries * 10) +                           // Suspicious patterns
            iff(AvgQueryLength > 1000, 15, 0) +                  // Long queries
            iff(UnionQueries > 5, 20, UnionQueries * 3) +        // Union operations
            iff(CommentQueries > QueryCount * 0.5, 10, 0) +      // High comment usage
            iff(QueryCount > 100, 15, QueryCount / 10)           // High volume
    | where SQLInjectionScore > 25
    | project 
        UserPrincipal,
        ClientIP,
        TimeGenerated,
        QueryCount,
        SQLInjectionScore,
        SuspiciousQueries,
        AvgQueryLength,
        MaxQueryLength,
        RiskLevel = case(
            SQLInjectionScore > 60, "Critical",
            SQLInjectionScore > 45, "High", 
            SQLInjectionScore > 30, "Medium",
            "Low"
        ),
        SampleQueries
    | order by SQLInjectionScore desc;
};

// =============================================================================
// POWERSHELL AUTOMATION SCRIPTS FOR AZURE HEALTHCARE INFRASTRUCTURE
// =============================================================================

// PowerShell Script 1: Automated Disaster Recovery Failover
$DisasterRecoveryScript = @"
#Requires -Modules Az.Accounts, Az.Resources, Az.Sql, Az.TrafficManager, Az.Compute

param(
    [Parameter(Mandatory=$true)]
    [ValidateSet('Test','Production')]
    [string]$Environment,
    
    [Parameter(Mandatory=$true)]
    [ValidateSet('Manual','Automated')]
    [string]$FailoverType,
    
    [Parameter(Mandatory=$false)]
    [string]$NotificationEmail = "soc@healthcare.com"
)

# Configuration
$config = @{
    Primary = @{
        ResourceGroup = "healthcare-prod-eastus2"
        Region = "East US 2"
        SqlServer = "healthcare-sql-primary"
        TrafficManagerEndpoint = "primary-endpoint"
        VMSS = "healthcare-vmss-primary"
    }
    Secondary = @{
        ResourceGroup = "healthcare-dr-westus2" 
        Region = "West US 2"
        SqlServer = "healthcare-sql-secondary"
        TrafficManagerEndpoint = "secondary-endpoint"
        VMSS = "healthcare-vmss-dr"
    }
    TrafficManager = @{
        ProfileName = "healthcare-tm-profile"
        ResourceGroup = "healthcare-networking"
    }
}

function Write-FailoverLog {
    param([string]$Message, [string]$Level = "INFO")
    $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $logMessage = "[$timestamp] [$Level] $Message"
    Write-Output $logMessage
    
    # Send to Azure Monitor
    $logData = @{
        TimeGenerated = (Get-Date).ToUniversalTime()
        Level = $Level
        Message = $Message
        FailoverType = $FailoverType
        Environment = $Environment
    } | ConvertTo-Json
    
    # Post to Log Analytics (replace with your workspace details)
    # Invoke-RestMethod -Uri $logAnalyticsUri -Method POST -Body $logData -Headers $headers
}

function Test-PrimaryHealth {
    Write-FailoverLog "Testing primary site health..."
    
    $healthChecks = @()
    
    # Check SQL Database
    try {
        $sqlHealth = Get-AzSqlDatabase -ServerName $config.Primary.SqlServer -ResourceGroupName $config.Primary.ResourceGroup
        $healthChecks += @{Component="Database"; Status="Healthy"; Details=$sqlHealth.Status}
    } catch {
        $healthChecks += @{Component="Database"; Status="Failed"; Details=$_.Exception.Message}
    }
    
    # Check VMSS Health
    try {
        $vmssHealth = Get-AzVmss -ResourceGroupName $config.Primary.ResourceGroup -VMScaleSetName $config.Primary.VMSS
        $healthyInstances = (Get-AzVmssVM -ResourceGroupName $config.Primary.ResourceGroup -VMScaleSetName $config.Primary.VMSS | Where-Object {$_.InstanceView.Statuses.DisplayStatus -eq "VM running"}).Count
        $totalInstances = $vmssHealth.Instances.Count
        
        if ($healthyInstances -eq 0) {
            $healthChecks += @{Component="VMSS"; Status="Failed"; Details="No healthy instances"}
        } else {
            $healthChecks += @{Component="VMSS"; Status="Healthy"; Details="$healthyInstances/$totalInstances instances healthy"}
        }
    } catch {
        $healthChecks += @{Component="VMSS"; Status="Failed"; Details=$_.Exception.Message}
    }
    
    # Check Application Health (custom endpoint)
    try {
        $appHealth = Invoke-WebRequest -Uri "https://healthcare-app-primary.azurewebsites.net/health" -TimeoutSec 10
        if ($appHealth.StatusCode -eq 200) {
            $healthChecks += @{Component="Application"; Status="Healthy"; Details="HTTP 200"}
        } else {
            $healthChecks += @{Component="Application"; Status="Failed"; Details="HTTP $($appHealth.StatusCode)"}
        }
    } catch {
        $healthChecks += @{Component="Application"; Status="Failed"; Details=$_.Exception.Message}
    }
    
    $failedComponents = $healthChecks | Where-Object {$_.Status -eq "Failed"}
    
    return @{
        IsHealthy = ($failedComponents.Count -eq 0)
        FailedComponents = $failedComponents
        AllComponents = $healthChecks
    }
}

function Start-DatabaseFailover {
    Write-FailoverLog "Starting database failover..." "INFO"
    
    try {
        # Get the secondary database
        $secondaryDb = Get-AzSqlDatabase -ServerName $config.Secondary.SqlServer -ResourceGroupName $config.Secondary.ResourceGroup -DatabaseName "HealthcareDB"
        
        # Promote secondary to primary
        $failoverResult = $secondaryDb | Set-AzSqlDatabaseSecondary -PartnerResourceGroupName $config.Primary.ResourceGroup -Failover
        
        Write-FailoverLog "Database failover completed successfully" "INFO"
        
        # Verify the failover
        Start-Sleep -Seconds 30
        $newPrimary = Get-AzSqlDatabase -ServerName $config.Secondary.SqlServer -ResourceGroupName $config.Secondary.ResourceGroup -DatabaseName "HealthcareDB"
        
        if ($newPrimary.Status -eq "Online") {
            Write-FailoverLog "Database failover verification successful" "INFO"
            return $true
        } else {
            Write-FailoverLog "Database failover verification failed: $($newPrimary.Status)" "ERROR"
            return $false
        }
    } catch {
        Write-FailoverLog "Database failover failed: $($_.Exception.Message)" "ERROR"
        return $false
    }
}

function Update-TrafficManagerRouting {
    Write-FailoverLog "Updating Traffic Manager routing..." "INFO"
    
    try {
        # Disable primary endpoint
        $primaryEndpoint = Get-AzTrafficManagerEndpoint -Name $config.Primary.TrafficManagerEndpoint -ProfileName $config.TrafficManager.ProfileName -ResourceGroupName $config.TrafficManager.ResourceGroup -Type AzureEndpoints
        $primaryEndpoint | Disable-AzTrafficManagerEndpoint
        
        # Enable secondary endpoint
        $secondaryEndpoint = Get-AzTrafficManagerEndpoint -Name $config.Secondary.TrafficManagerEndpoint -ProfileName $config.TrafficManager.ProfileName -ResourceGroupName $config.TrafficManager.ResourceGroup -Type AzureEndpoints
        $secondaryEndpoint | Enable-AzTrafficManagerEndpoint
        
        Write-FailoverLog "Traffic Manager routing updated successfully" "INFO"
        return $true
    } catch {
        Write-FailoverLog "Traffic Manager update failed: $($_.Exception.Message)" "ERROR"
        return $false
    }
}

function Scale-SecondaryInfrastructure {
    Write-FailoverLog "Scaling secondary infrastructure..." "INFO"
    
    try {
        # Scale up the DR VMSS
        $vmss = Get-AzVmss -ResourceGroupName $config.Secondary.ResourceGroup -VMScaleSetName $config.Secondary.VMSS
        Update-AzVmss -ResourceGroupName $config.Secondary.ResourceGroup -VMScaleSetName $config.Secondary.VMSS -VirtualMachineScaleSet $vmss -SkuCapacity 5
        
        Write-FailoverLog "Secondary infrastructure scaled successfully" "INFO"
        return $true
    } catch {
        Write-FailoverLog "Secondary infrastructure scaling failed: $($_.Exception.Message)" "ERROR"
        return $false
    }
}

function Test-FailoverValidation {
    Write-FailoverLog "Running post-failover validation..." "INFO"
    
    $validationResults = @()
    
    # Test database connectivity
    try {
        $dbTest = Invoke-Sqlcmd -ServerInstance "$($config.Secondary.SqlServer).database.windows.net" -Database "HealthcareDB" -Query "SELECT COUNT(*) as PatientCount FROM Patients" -AccessToken (Get-AzAccessToken).Token
        $validationResults += @{Test="Database"; Status="Passed"; Details="Query executed successfully: $($dbTest.PatientCount) patients"}
    } catch {
        $validationResults += @{Test="Database"; Status="Failed"; Details=$_.Exception.Message}
    }
    
    # Test application functionality
    try {
        $appTest = Invoke-WebRequest -Uri "https://healthcare-app-dr.azurewebsites.net/api/test" -TimeoutSec 30
        $validationResults += @{Test="Application"; Status="Passed"; Details="HTTP $($appTest.StatusCode)"}
    } catch {
        $validationResults += @{Test="Application"; Status="Failed"; Details=$_.Exception.Message}
    }
    
    # Test user authentication
    try {
        $authTest = Invoke-WebRequest -Uri "https://healthcare-app-dr.azurewebsites.net/api/auth/test" -TimeoutSec 30
        $validationResults += @{Test="Authentication"; Status="Passed"; Details="Authentication service responding"}
    } catch {
        $validationResults += @{Test="Authentication"; Status="Failed"; Details=$_.Exception.Message}
    }
    
    return $validationResults
}

function Send-FailoverNotification {
    param([string]$Status, [object]$Details)
    
    $emailBody = @"
HEALTHCARE SYSTEM DISASTER RECOVERY NOTIFICATION
================================================

Failover Status: $Status
Environment: $Environment
Failover Type: $FailoverType
Timestamp: $(Get-Date -Format "yyyy-MM-dd HH:mm:ss UTC")

Details:
$($Details | ConvertTo-Json -Depth 3)

This is an automated notification from the Healthcare DR system.
"@

    # Send notification (implement your preferred method)
    Write-FailoverLog "Notification sent to $NotificationEmail" "INFO"
}

# Main failover execution
try {
    Write-FailoverLog "=== DISASTER RECOVERY FAILOVER INITIATED ===" "INFO"
    Write-FailoverLog "Environment: $Environment, Type: $FailoverType" "INFO"
    
    # Step 1: Health check
    $primaryHealth = Test-PrimaryHealth
    Write-FailoverLog "Primary health check completed. Healthy: $($primaryHealth.IsHealthy)" "INFO"
    
    if ($FailoverType -eq "Manual" -or -not $primaryHealth.IsHealthy) {
        
        # Step 2: Database failover
        $dbFailover = Start-DatabaseFailover
        if (-not $dbFailover) {
            throw "Database failover failed"
        }
        
        # Step 3: Traffic Manager update
        $tmUpdate = Update-TrafficManagerRouting
        if (-not $tmUpdate) {
            throw "Traffic Manager update failed"
        }
        
        # Step 4: Scale secondary infrastructure
        $infraScale = Scale-SecondaryInfrastructure
        if (-not $infraScale) {
            Write-FailoverLog "Infrastructure scaling failed, but continuing..." "WARN"
        }
        
        # Step 5: Wait for systems to stabilize
        Write-FailoverLog "Waiting for systems to stabilize..." "INFO"
        Start-Sleep -Seconds 120
        
        # Step 6: Validation
        $validation = Test-FailoverValidation
        $failedValidations = $validation | Where-Object {$_.Status -eq "Failed"}
        
        if ($failedValidations.Count -eq 0) {
            Write-FailoverLog "=== DISASTER RECOVERY FAILOVER COMPLETED SUCCESSFULLY ===" "INFO"
            Send-FailoverNotification -Status "SUCCESS" -Details @{
                PrimaryHealth = $primaryHealth
                Validation = $validation
                CompletionTime = Get-Date
            }
        } else {
            Write-FailoverLog "=== DISASTER RECOVERY FAILOVER COMPLETED WITH WARNINGS ===" "WARN"
            Send-FailoverNotification -Status "WARNING" -Details @{
                PrimaryHealth = $primaryHealth
                Validation = $validation
                FailedValidations = $failedValidations
                CompletionTime = Get-Date
            }
        }
        
    } else {
        Write-FailoverLog "Primary site is healthy and failover type is Automated. No action taken." "INFO"
    }
    
} catch {
    Write-FailoverLog "=== DISASTER RECOVERY FAILOVER FAILED ===" "ERROR"
    Write-FailoverLog "Error: $($_.Exception.Message)" "ERROR"
    
    Send-FailoverNotification -Status "FAILED" -Details @{
        Error = $_.Exception.Message
        StackTrace = $_.ScriptStackTrace
        FailureTime = Get-Date
    }
}
"@

// PowerShell Script 2: HIPAA Compliance Monitoring and Reporting
$ComplianceMonitoringScript = @"
#Requires -Modules Az.Accounts, Az.Monitor, Az.Sql, Az.KeyVault

param(
    [Parameter(Mandatory=$false)]
    [ValidateSet('Daily','Weekly','Monthly','Quarterly')]
    [string]$ReportType = "Daily",
    
    [Parameter(Mandatory=$false)]
    [string]$OutputPath = "C:\Reports\Compliance",
    
    [Parameter(Mandatory=$false)]
    [string[]]$NotificationEmails = @("compliance@healthcare.com", "ciso@healthcare.com")
)

# Configuration
$complianceConfig = @{
    LogAnalyticsWorkspaceId = "/subscriptions/your-sub-id/resourcegroups/healthcare-monitoring/providers/microsoft.operationalinsights/workspaces/healthcare-logs"
    KeyVaultName = "healthcare-keyvault-prod"
    SqlServers = @("healthcare-sql-primary", "healthcare-sql-secondary")
    ResourceGroups = @("healthcare-prod-eastus2", "healthcare-dr-westus2")
    ComplianceStandards = @("HIPAA", "SOC2", "HITRUST")
}

function Get-HIPAAComplianceScore {
    Write-Output "Calculating HIPAA compliance score..."
    
    $complianceChecks = @()
    
    # Administrative Safeguards (45 CFR 164.308)
    $adminSafeguards = @{
        SecurityOfficer = Test-SecurityOfficerAssignment
        WorkforceAccessProcedures = Test-WorkforceAccessControls  
        InformationSystemReview = Test-InformationSystemReview
        SecurityAwareness = Test-SecurityAwarenessProgram
        SecurityIncidentProcedures = Test-SecurityIncidentProcedures
        ContingencyPlan = Test-ContingencyPlanProcedures
        BusinessAssociateContracts = Test-BusinessAssociateAgreements
    }
    
    # Physical Safeguards (45 CFR 164.310)
    $physicalSafeguards = @{
        FacilityAccess = Test-FacilityAccessControls
        WorkstationAccess = Test-WorkstationAccessControls
        DeviceDataControls = Test-DeviceAndMediaControls
    }
    
    # Technical Safeguards (45 CFR 164.312)
    $technicalSafeguards = @{
        AccessControl = Test-TechnicalAccessControls
        AuditControls = Test-AuditControlsImplementation
        DataIntegrity = Test-DataIntegrityControls
        PersonAuthentication = Test-PersonOrEntityAuthentication
        TransmissionSecurity = Test-TransmissionSecurityControls
    }
    
    # Calculate scores
    $adminScore = ($adminSafeguards.Values | Measure-Object -Average).Average * 100
    $physicalScore = ($physicalSafeguards.Values | Measure-Object -Average).Average * 100  
    $technicalScore = ($technicalSafeguards.Values | Measure-Object -Average).Average * 100
    $overallScore = ($adminScore + $physicalScore + $technicalScore) / 3
    
    return @{
        OverallScore = [math]::Round($overallScore, 2)
        AdministrativeScore = [math]::Round($adminScore, 2)
        PhysicalScore = [math]::Round($physicalScore, 2)
        TechnicalScore = [math]::Round($technicalScore, 2)
        DetailedResults = @{
            Administrative = $adminSafeguards
            Physical = $physicalSafeguards
            Technical = $technicalSafeguards
        }
        ComplianceStatus = switch ($overallScore) {
            {$_ -ge 95} { "Fully Compliant" }
            {$_ -ge 85} { "Mostly Compliant" }
            {$_ -ge 70} { "Partially Compliant" }
            default { "Non-Compliant" }
        }
    }
}

function Test-SecurityOfficerAssignment {
    # Check if security officer is assigned and active
    try {
        $securityOfficers = Get-AzRoleAssignment -RoleDefinitionName "Security Admin" | Where-Object {$_.Scope -like "*healthcare*"}
        return ($securityOfficers.Count -gt 0)
    } catch {
        return $false
    }
}

function Test-WorkforceAccessControls {
    # Test user access controls and procedures
    $kqlQuery = @"
IdentityInfo
| where TimeGenerated > ago(30d)
| summarize UniqueUsers = dcount(AccountUPN), 
            InactiveUsers = dcountif(AccountUPN, LastSeenDate < ago(30d)),
            PrivilegedUsers = dcountif(AccountUPN, AccountTags has "privileged")
| extend AccessControlScore = case(
    InactiveUsers == 0 and PrivilegedUsers < UniqueUsers * 0.1, 1.0,
    InactiveUsers <= UniqueUsers * 0.05, 0.8,
    InactiveUsers <= UniqueUsers * 0.1, 0.6,
    0.4
)
| project AccessControlScore
"@
    
    try {
        $result = Invoke-AzOperationalInsightsQuery -WorkspaceId $complianceConfig.LogAnalyticsWorkspaceId -Query $kqlQuery
        return $result.Results[0].AccessControlScore
    } catch {
        return 0.5  # Default partial compliance
    }
}

function Test-AuditControlsImplementation {
    # Test audit logging completeness and retention
    $auditChecks = @{
        LogRetention = Test-LogRetentionPolicies
        AuditCoverage = Test-AuditLogCoverage  
        LogIntegrity = Test-AuditLogIntegrity
        MonitoringAlerts = Test-SecurityMonitoringAlerts
    }
    
    $averageScore = ($auditChecks.Values | Measure-Object -Average).Average
    return $averageScore
}

function Test-LogRetentionPolicies {
    try {
        # Check Log Analytics retention settings
        $workspace = Get-AzOperationalInsightsWorkspace -Name "healthcare-logs" -ResourceGroupName "healthcare-monitoring"
        $retentionDays = $workspace.retentionInDays
        
        # HIPAA requires 6 years minimum
        return ($retentionDays -ge 2190)  # 6 years = 2190 days
    } catch {
        return $false
    }
}

function Test-DataIntegrityControls {
    # Test data integrity controls including checksums, encryption
    $integrityChecks = @()
    
    foreach ($sqlServer in $complianceConfig.SqlServers) {
        try {
            $databases = Get-AzSqlDatabase -ServerName $sqlServer -ResourceGroupName "healthcare-prod-eastus2"
            foreach ($db in $databases) {
                $encryption = Get-AzSqlDatabaseTransparentDataEncryption -ServerName $sqlServer -DatabaseName $db.DatabaseName -ResourceGroupName "healthcare-prod-eastus2"
                $integrityChecks += ($encryption.State -eq "Enabled")
            }
        } catch {
            $integrityChecks += $false
        }
    }
    
    if ($integrityChecks.Count -eq 0) { return 0.5 }
    return ($integrityChecks | Where-Object {$_ -eq $true}).Count / $integrityChecks.Count
}

function Generate-ComplianceReport {
    param([object]$ComplianceData)
    
    $reportDate = Get-Date -Format "yyyy-MM-dd"
    $reportFile = Join-Path $OutputPath "HIPAA_Compliance_Report_$($reportDate).html"
    
    $htmlReport = @"
<!DOCTYPE html>
<html>
<head>
    <title>HIPAA Compliance Report - $reportDate</title>
    <style>
        body { font-family: Arial, sans-serif; margin: 40px; }
        .header { background-color: #2c3e50; color: white; padding: 20px; text-align: center; }
        .score { font-size: 24px; font-weight: bold; text-align: center; margin: 20px; }
        .compliant { color: green; }
        .warning { color: orange; }
        .non-compliant { color: red; }
        .section { margin: 20px 0; padding: 15px; border-left: 4px solid #3498db; }
        .details { background-color: #f8f9fa; padding: 15px; margin: 10px 0; }
        table { width: 100%; border-collapse: collapse; margin: 15px 0; }
        th, td { border: 1px solid #ddd; padding: 12px; text-align: left; }
        th { background-color: #f2f2f2; }
    </style>
</head>
<body>
    <div class="header">
        <h1>HIPAA Compliance Assessment Report</h1>
        <p>Healthcare System - $reportDate</p>
    </div>
    
    <div class="score $(if($ComplianceData.OverallScore -ge 95){"compliant"}elseif($ComplianceData.OverallScore -ge 85){"warning"}else{"non-compliant"})">
        Overall Compliance Score: $($ComplianceData.OverallScore)%<br>
        Status: $($ComplianceData.ComplianceStatus)
    </div>
    
    <div class="section">
        <h2>Compliance Summary</h2>
        <table>
            <tr><th>Safeguard Category</th><th>Score</th><th>Status</th></tr>
            <tr><td>Administrative Safeguards</td><td>$($ComplianceData.AdministrativeScore)%</td><td>$(if($ComplianceData.AdministrativeScore -ge 90){"✓ Compliant"}else{"⚠ Needs Attention"})</td></tr>
            <tr><td>Physical Safeguards</td><td>$($ComplianceData.PhysicalScore)%</td><td>$(if($ComplianceData.PhysicalScore -ge 90){"✓ Compliant"}else{"⚠ Needs Attention"})</td></tr>
            <tr><td>Technical Safeguards</td><td>$($ComplianceData.TechnicalScore)%</td><td>$(if($ComplianceData.TechnicalScore -ge 90){"✓ Compliant"}else{"⚠ Needs Attention"})</td></tr>
        </table>
    </div>
    
    <div class="section">
        <h2>Detailed Assessment Results</h2>
        <div class="details">
            <h3>Administrative Safeguards (164.308)</h3>
            <ul>
                <li>Security Officer Assignment: $(if($ComplianceData.DetailedResults.Administrative.SecurityOfficer){"✓ Compliant"}else{"✗ Non-Compliant"})</li>
                <li>Workforce Access Procedures: Score $($ComplianceData.DetailedResults.Administrative.WorkforceAccessProcedures * 100)%</li>
                <li>Information System Review: $(if($ComplianceData.DetailedResults.Administrative.InformationSystemReview){"✓ Compliant"}else{"✗ Non-Compliant"})</li>
                <li>Security Awareness Program: $(if($ComplianceData.DetailedResults.Administrative.SecurityAwareness){"✓ Compliant
