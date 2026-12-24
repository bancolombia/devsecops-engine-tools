# Module Engine Container

## Overview

The `engine_container` module is responsible for vulnerability scanning of container images within the DevSecOps Engine Tools platform. It automates the execution of container scanning tools, processes scan configurations, manages exclusions, and integrates results for further risk analysis and reporting.

## Configuration Structure

The module is configured through two main JSON files located in `example_remote_config_local/engine_sca/engine_container/`:

### ConfigTool.json

Main configuration file that defines scanning behavior, tool versions, and security policies.

```json
{
  "PRISMA_CLOUD": {
    "TWISTCLI_PATH": "twistcli",
    "MIN_TWISTCLI_VERSION": "",
    "PRISMA_CONSOLE_URL": "",
    "PRISMA_API_VERSION": "",
    "SBOM_FORMAT": "cyclonedx_json",
    "SCAN_RETRIES": 1,
    "SCAN_RETRY_DELAY_SECONDS": 0,
    "SCAN_RETRIES_TAR": 1,
    "SCAN_RETRY_DELAY_TAR_SECONDS": 0
  },
  "TRIVY": {
    "TRIVY_VERSION": "0.62.1",
    "SBOM_FORMAT": "cyclonedx",
    "VULN_TYPE": "all",
    "IGNORE_UNFIXED": false
  },
  "SBOM": {
    "ENABLED": false,
    "BRANCH_FILTER": ["trunk", "main"]
  },
  "GET_IMAGE_BASE": {
    "ENABLED": false,
    "BASE_IMAGE_LABELS": ["com.example.label1", "com.example.label2"],
    "LABEL_KEYS": {
      "baseline_date": "x86.baseline.date",
      "specific_use": "evc/uso_especifico",
      "key_image_exception": "x86.image.name"
    }
  },
  "VALIDATE_BASE_IMAGE_DATE": {
    "ENABLED": false,
    "REFERENCE_IMAGE_DATE": "20250206"
  },
  "BLACK_LIST_BASE_IMAGE": {
    "ENABLED": false,
    "BLACK_LIST": ["/test/"]
  },
  "CROSS_APPROVAL_EXCLUSIONS": {
    "ENABLED": false,
    "MAX_RETRIES_QUERY": 3
  },
  "MESSAGE_INFO_ENGINE_CONTAINER": "engine_container run successfully",
  "IGNORE_SEARCH_PATTERN": "(.*_demo0|.*_cer)",
  "REGEX_CLEAN_END_PIPELINE_NAME": "",
  "THRESHOLD": {
    "VULNERABILITY": {
      "Critical": 99,
      "High": 99,
      "Medium": 99,
      "Low": 999
    },
    "QUALITY_VULNERABILITY_MANAGEMENT": {
      "PTS": [
        {
          "Product Type Name": {
            "APPS": ["CodeApp", "CodeApp1", "CodeApp12"],
            "PROFILE": "STRONG",
            "PROFILE_PRIORITY": "STRONG_PRIORITY"
          }
        },
        {
          "Product Type Name2": {
            "APPS": "ALL",
            "PROFILE": "MODERATE",
            "PROFILE_PRIORITY": "MODERATE_PRIORITY"
          }
        }
      ],
      "STRONG": {
        "Critical": 0,
        "High": 0,
        "Medium": 5,
        "Low": 15
      },
      "MODERATE": {
        "Critical": 1,
        "High": 3,
        "Medium": 5,
        "Low": 15
      },
      "STRONG_PRIORITY": {
          "Very Critical": 0,
          "Critical": 0,
          "High": 5,
          "Mediumv Low": 15
      },
      "MODERATE_PRIORITY": {
          "Very Critical": 1,
          "Critical": 3,
          "High": 5,
          "Mediumv Low": 15
      }
    },
    "COMPLIANCE": {
      "Critical": 1
    },
    "PRIORITY": {
        "Very Critical": 99,
        "Critical": 99,
        "High": 99,
        "Medium Low": 99
    }
  }
}
```

#### Configuration Parameters

##### Prisma Cloud Configuration
- **TWISTCLI_PATH**: Path to Prisma Cloud's twistcli binary (e.g., `"twistcli"`). If a binary with this name is found in `PATH`, it is reused instead of downloading a new one.
- **MIN_TWISTCLI_VERSION**: Optional minimum required twistcli version (e.g., `"34.04.160"`). If the binary found in `PATH` is older, it is ignored and a fresh copy is downloaded instead. Leave empty to accept any version found in `PATH`.
- **PRISMA_CONSOLE_URL**: URL of the Prisma Cloud console for API access
- **PRISMA_API_VERSION**: API version to use for Prisma Cloud integration
- **SBOM_FORMAT**: SBOM output format (`"cyclonedx_json"` for CycloneDX JSON format)
- **SCAN_RETRIES**: Number of retry attempts for normal image scans (minimum 1)
- **SCAN_RETRY_DELAY_SECONDS**: Delay (seconds) between retries for normal image scans
- **SCAN_RETRIES_TAR**: Number of retry attempts for TAR image scans (minimum 1)
- **SCAN_RETRY_DELAY_TAR_SECONDS**: Delay (seconds) between retries for TAR image scans

##### Trivy Configuration
- **TRIVY_VERSION**: Trivy scanner version to use (e.g., `"0.62.1"`)
- **SBOM_FORMAT**: SBOM output format (`"cyclonedx"` for CycloneDX format)
- **VULN_TYPE**: Types of vulnerabilities to scan (`"all"` for comprehensive scanning)
- **IGNORE_UNFIXED**: Boolean flag to ignore vulnerabilities without available fixes

##### Cortex Cloud Scan Output
- When `--use_secrets_manager false`, pass Cortex credentials with `--token_engine_container "API_KEY_ID:API_KEY"`. Secret Manager credentials take precedence when both Cortex values are present. Inject CLI credentials from protected pipeline variables; do not hardcode them in pipeline files.
- Cortex CLI may print update notices before the `<SCAN_INTRO_START>` / `<SCAN_INTRO_END>` block. The engine discards this entire prefix before parsing the JSON report.
- Plain JSON reports without an introduction are also supported. Missing or malformed JSON remains a scan-results error, not evidence that the image has no findings.
- The saved report retains the original Cortex fields and adds `results[].vulnerabilities[]` using the shared Prisma-compatible normalization. Vultracker/DefectDojo imports this report with the `Twistlock Image Scan` parser; mapping the scanner name alone does not make the native Cortex JSON compatible.
- Only XDM findings with a vulnerability identifier are converted to vulnerability records; malware and secret findings are not imported as vulnerabilities by this mapping.
- `layerInstruction` contains the Cortex layer digest (`Layer ID: ...`) because Cortex does not report the Dockerfile instruction. `packagePath` comes from the binary path in `module_finding_id` (or `xdm.file.path`), and `type` from `xdm.software_package.type`.
- When a base image is detected, `baseImage` is written for vulnerabilities matching `All.CORTEX` exclusions (or cross-approval exclusions), using the same logic as Prisma.

##### SBOM (Software Bill of Materials) Configuration
- **ENABLED**: Boolean flag to enable/disable SBOM generation
- **BRANCH_FILTER**: Array of branch names that trigger SBOM generation (e.g., `["trunk", "main"]`)

##### Base Image Management
**GET_IMAGE_BASE Configuration:**
- **ENABLED**: Boolean flag to enable base image detection
- **BASE_IMAGE_LABELS**: Array of Docker labels to identify base images
- **LABEL_KEYS**: Mapping of semantic keys to actual Docker label names:
  - `baseline_date`: Label containing the baseline date for the image
  - `specific_use`: Label indicating specific use cases
  - `key_image_exception`: Label for image name exceptions

**VALIDATE_BASE_IMAGE_DATE Configuration:**
- **ENABLED**: Boolean flag to enable base image date validation
- **REFERENCE_IMAGE_DATE**: Reference date in YYYYMMDD format for validation (e.g., `"20250206"`)

**BLACK_LIST_BASE_IMAGE Configuration:**
- **ENABLED**: Boolean flag to enable base image blacklisting
- **BLACK_LIST**: Array of patterns to blacklist base images (e.g., `["/test/"]`)

**CROSS_APPROVAL_EXCLUSIONS Configuration:**
- **ENABLED**: Boolean flag to include approved and unexpired cross-approval exclusions from Defect Dojo in container vulnerability evaluation
- **MAX_RETRIES_QUERY**: Maximum number of attempts for the Defect Dojo query (defaults to `3`; waits 5 seconds between attempts)
- The Defect Dojo host is taken from `VULNERABILITY_MANAGER.DEFECT_DOJO.HOST_DEFECT_DOJO` in `engine_core/ConfigTool.json` (the same host used by the rest of the Defect Dojo integration). The `crossapproval_requests` endpoint is appended automatically and only approved requests are requested via the `status=approved` query parameter. When enabled, the existing Defect Dojo token is used to authenticate the request.
- An exclusion applies only when vulnerability ID, scope, and severity or priority match, and the scanned image is present in `component.values` for a component of type `image`. Other component types are ignored by this container flow.
- When multiple image-specific exclusions match a finding, the exclusions table uses the reason and dates from the one with the latest `expired_date`, regardless of API response order. Dates are compared chronologically (`DDMMYYYY`); an empty date or `"undefined"` (case-insensitive) ranks below a populated date and is displayed as `NA`. Image-specific matches retain precedence over generic exclusions.
- This setting only affects vulnerability findings. Base image date and blacklist exceptions continue to be controlled by `Exclusions.json`.

##### General Configuration
- **MESSAGE_INFO_ENGINE_CONTAINER**: Success message displayed when engine completes successfully
- **IGNORE_SEARCH_PATTERN**: Regex pattern to exclude images from scanning (e.g., `"(.*_demo0|.*_cer)"`)
- **REGEX_CLEAN_END_PIPELINE_NAME**: Regex pattern to clean pipeline names

##### Threshold Configuration
**Basic Vulnerability Thresholds:**
- **VULNERABILITY**: High tolerance thresholds for development/testing:
  - `Critical`: Maximum 99 critical vulnerabilities
  - `High`: Maximum 99 high severity vulnerabilities
  - `Medium`: Maximum 99 medium severity vulnerabilities
  - `Low`: Maximum 999 low severity vulnerabilities

**Quality-Based Vulnerability Management:**
- **PTS (Product Type Specifications)**: Array of product-specific configurations:
  - Product type definitions with associated applications and security profiles
  - `APPS`: Array of application names or `"ALL"` for universal application
  - `PROFILE`: Security profile (`"STRONG"` or `"MODERATE"`)
  - `PROFILE_PRIORITY`: Security profile to priority (`"STRONG_PRIORITY"` or `"MODERATE_PRIORITY"`)

**Security Profiles:**
- **STRONG Profile**: Strict security requirements:
  - `Critical`: 0 (zero tolerance)
  - `High`: 0 (zero tolerance)
  - `Medium`: Maximum 5
  - `Low`: Maximum 15
- **MODERATE Profile**: Balanced security requirements:
  - `Critical`: Maximum 1
  - `High`: Maximum 3
  - `Medium`: Maximum 5
  - `Low`: Maximum 15
- **STRONG_PRIORITY Profile**: Strict security requirements:
  - `Very Critical`: 0 (zero tolerance)
  - `Critical`: 0 (zero tolerance)
  - `High`: Maximum 5
  - `Medium Low`: Maximum 15
- **MODERATE_PRIORITY Profile**: Balanced security requirements:
  - `Very Critical`: Maximum 1
  - `Critical`: Maximum 3
  - `High`: Maximum 5
  - `Medium Low`: Maximum 15

**Compliance Thresholds:**
- **COMPLIANCE**: Compliance issue limits:
  - `Critical`: Maximum 1 critical compliance issue

- **PRIORITY**: High tolerance thresholds for development/testing:
  - `Very Critical`: Maximum 99 very critical priority vulnerabilities
  - `Critical`: Maximum 99 critical priority vulnerabilities
  - `High`: Maximum 99 high priority vulnerabilities
  - `Medium Low`: Maximum 999 medium low priority vulnerabilities

### Exclusions.json

Defines exclusion rules for repositories and specific vulnerability findings.

#### Structure
```json
{
  "All": {
    "PRISMA": [
      {
        "id": "",
        "where": "all",
        "create_date": "24012023",
        "expired_date": "22092023",
        "severity": "high",
        "hu": "345345",
        "reason": "False Positive"
      }
    ]
  },
  "Repository_Test": {
    "VALIDATE_BASE_IMAGE_DATE": {
      "create_date": "21022024",
      "expired_date": "26052024",
      "hu": "2342342"
    },
    "BLACK_LIST_BASE_IMAGE": {
      "create_date": "21022024",
      "expired_date": "26052024",
      "hu": "2342342"
    },
    "PRISMA": [
      {
        "id": "CVE-2023-6237",
        "cve_id": "CVE-2023-6237",
        "expired_date": "21092024",
        "create_date": "24012023",
        "severity": "high",
        "hu": "345345"
      }
    ]
  },
  "BY_PATTERN_SEARCH": {
    ".*_Repository_Test": {
      "THRESHOLD": {
        "VULNERABILITY": {
          "Critical": 1,
          "High": 4,
          "Medium": 10,
          "Low": 15
        }
      },
      "PRISMA": [
        {
          "id": "CVE-2023-6237",
          "cve_id": "CVE-2023-6237",
          "expired_date": "21092024",
          "create_date": "24012023",
          "severity": "high",
          "hu": "345345"
        }
      ]
    }
  }
}
```

#### Exclusion Types
- **All**: Global exclusions applied to all repositories
- **Repository-specific**: Exclusions for specific repositories (e.g., `"Repository_Test"`)
- **BY_PATTERN_SEARCH**: Regex-based exclusions matching multiple pipeline names at once. Each key is a regex evaluated with `re.match(pattern, pipeline_name, re.IGNORECASE)` against the pipeline name; the first matching pattern's block is used
  - Supports both **THRESHOLD** overrides and **tool-specific exclusion lists** (e.g., `PRISMA`), the same way an exact repository match does
  - Only evaluated when there is no exact repository key match in `Exclusions.json` (exact match always takes precedence over pattern match)
  - Note: base-image filtering (`key_image_exception`/`source_images`) only applies to the `"All"` block; it is not applied to repository-specific or `BY_PATTERN_SEARCH` matches
- **Tool-specific exclusions**: Organized by scanning tool:
  - `PRISMA`: Exclusions for Prisma Cloud findings
  - `TRIVY`: Exclusions for Trivy findings (if needed)
- **Feature-specific exclusions**: Configuration feature bypasses:
  - `VALIDATE_BASE_IMAGE_DATE`: Skip base image date validation
  - `BLACK_LIST_BASE_IMAGE`: Skip base image blacklist checking

#### Exclusion Fields
**Vulnerability Exclusions:**
- `id`: Vulnerability identifier or empty for general exclusions
- `cve_id`: Specific CVE identifier for targeted exclusions
- `where`: Scope of exclusion (`"all"` for global or specific image/path)
- `create_date`: Date when exclusion was created (format: DDMMYYYY)
- `expired_date`: Expiration date for the exclusion (format: DDMMYYYY)
- `severity`: Vulnerability severity level in lowercase (e.g., `"critical"`, `"high"`, `"medium"`, `"low"`) used to match against the finding's severity
- `priority`: Alternative to `severity` per the `Exclusions` model - equally interchangeable, since an exclusion is applied when either `severity` or `priority` matches the finding (e.g., `"Very Critical"`, `"Critical"`, `"High"`, `"Medium Low"`)
- `hu`: Human user identifier for audit trail
- `reason`: Justification for exclusion (e.g., `"False Positive"`, `"Business Risk Accepted"`)

**Feature Exclusions:**
- `create_date`: Date when feature exclusion was created
- `expired_date`: Expiration date for the feature exclusion
- `hu`: Human user identifier for audit trail

## Main Responsibilities

- **Container SCA Orchestration:** Executes container scanning tools (Trivy, Prisma Cloud) on container images
- **Configuration Management:** Loads and processes scan configurations and exclusions from remote repositories
- **Image Discovery:** Identifies and manages container images to be scanned with pattern-based filtering
- **Exclusions Management:** Applies exclusion rules based on configuration and DevSecOps policy with audit trail
- **Result Processing:** Aggregates and normalizes findings for risk evaluation and reporting
- **SBOM Generation:** Supports extraction and management of Software Bill of Materials (SBOM) for container images
- **Base Image Validation:** Validates base image compliance including date validation and blacklist checking
- **Quality-based Thresholds:** Applies different security profiles based on product types and applications

## Key Components

- `runner_container_scan.py`: Main entry point for container scan orchestration
- `entry_point_tool.py`: Initializes the container SCA engine and triggers the scan process
- `container_sca_scan.py`: Core use case for executing the scan, handling configuration, exclusions, and result aggregation
- **Adapters:** Integrations for container scanning tools (Trivy, Prisma Cloud) and Docker image management

## Supported Tools and Features

- **Trivy:** Comprehensive vulnerability scanning with SBOM generation and configurable vulnerability types
- **Prisma Cloud:** Advanced container security scanning with enterprise policy enforcement and console integration
- **SBOM Support:** Extracts and manages SBOMs in CycloneDX format for container images with branch-specific triggers
- **Base Image Management:** Validates base image compliance, dates, and blacklist rules with Docker label integration
- **Quality-based Security:** Applies different security profiles (STRONG/MODERATE) based on product types and applications
- **Configurable Exclusions:** Supports exclusion of images, vulnerabilities, and features with expiration dates and audit trail
- **Multi-format Support:** Handles various SBOM formats and vulnerability report formats

## Example Usage

The container SCA engine is typically invoked as part of the overall DevSecOps pipeline, after container images are built or updated:

### Trivy Scanning
```sh
devsecops-engine-tools \
	--platform_devops github \
	--remote_config_source github \
	--remote_config_repo my-org/devsecops-config \
	--module engine_container \
	--tool trivy \
	--image_to_scan myimage:latest
```

### Prisma Cloud Scanning
```sh
devsecops-engine-tools \
--platform_devops azure \
	--remote_config_source azure \
	--module engine_container \
	--tool prisma \
	--image_to_scan registry.example.com/myapp:v1.0.0
```

## Configuration Guidelines

### Setting Up Quality-based Thresholds
1. Define product types in the `PTS` array with associated applications
2. Assign appropriate security profiles (`STRONG` for critical apps, `MODERATE` for others)
3. Use `"ALL"` in the `APPS` field for universal application to a product type
4. Regularly review and update security profiles based on risk assessments

### Managing Base Image Policies
1. Configure `BASE_IMAGE_LABELS` to match your organization's Docker labeling strategy
2. Set appropriate `REFERENCE_IMAGE_DATE` for base image validation
3. Maintain `BLACK_LIST` patterns to prevent use of vulnerable or deprecated base images
4. Use label mapping in `LABEL_KEYS` to standardize across different image sources

### Exclusion Management
1. Add vulnerability exclusions with specific CVE IDs when possible
2. Include detailed reasons for exclusions for audit compliance
3. Set realistic expiration dates and review expired exclusions regularly
4. Use repository-specific exclusions instead of global ones when possible
5. Document business justification for risk acceptance
6. Use `BY_PATTERN_SEARCH` when the same THRESHOLD and/or tool exclusions must apply to a group of pipelines matching a naming convention (e.g., `".*_Repository_Test"`), instead of duplicating the same block across many repository-specific entries

### SBOM Configuration
1. Enable SBOM generation for production branches only to reduce overhead
2. Choose appropriate SBOM format based on your toolchain requirements
3. Integrate SBOM data with vulnerability management and compliance systems

## Extensibility

- New container scanning tools can be added by extending the adapters and use cases
- Custom security profiles can be defined for specific product types or applications
- Supports integration with various container registries and CI/CD platforms
- Base image validation logic can be extended for additional compliance requirements
- SBOM processing can be enhanced for integration with supply chain security tools

## Testing

- Unit tests are provided in the `test/` directory, covering orchestration logic, configuration parsing, and exclusion handling
- Integration tests validate tool execution, SBOM generation, and result processing workflows
- Base image validation and quality-based threshold testing included