# TenableAutomator

A Python utility that i've been using to automate the extraction of mitigated vulnerabilities from Tenable.sc and compare them against an existing Excel tracking sheet.

The tracker file look like this:... I'll add it later 😅😅😅

## Features

*   **Fetch Mitigated Vulnerabilities**: Connects to Tenable.sc API to retrieve vulnerabilities mitigated within a specified timeframe (default: last 7 days) and stores them to a CSV file.
*   **Optional Tracker Comparison**: Optionally compares the retrieved data against a tracking sheet (`.xlsb`, `.xlsx`, or `.csv`) to identify which tracked vulnerabilities have been fixed.
*   **Filtering**: Automatically filters out already closed status ("Terminée") from the tracker during comparison.
*   **Results Export**: Generates CSV reports of the findings.

## Prerequisites

*   Python 3.x
*   Access to a Tenable.sc instance (Host IP, Username, Password)
*   Network visibility to the Tenable.sc host

## Installation [Linux]

1.  Clone the repository and navigate to the directory:
    ```bash
    git clone https://github.com/The-darknova/TenableSC_vuln_mitigation_tracker.git
    cd TenableSC_vuln_mitigation_tracker
    ```

2.  Create a venv and Install the required dependencies:
    ```bash
    python3 -m venv venv && source venv/bin/activate
    pip install -r requirements.txt
    ```

## Usage

Run the script using python. You will be prompted for your Tenable.sc credentials securely.

```bash
python TrackerUpdate.py -i <TENABLE_HOST> [options]
```

### Arguments

| Argument | Flag | Required | Default | Description |
| :--- | :--- | :---: | :--- | :--- |
| **Host** | `-i`, `--host` | Yes | - | IP address or hostname of the Tenable.sc server. |
| **Compare File** | `-c`, `--compare` | No | `None` | Path to the tracking file (`.xlsb`, `.xlsx`, or `.csv`). If omitted, only stores mitigated vulnerabilities. |
| **Output File** | `-o`, `--output` | No | `mitigated_vulns.csv` / `unmitigated_vulns.csv` | File to save the raw vulnerabilities fetched from Tenable (`unmitigated_vulns.csv` when `-u` is used). |
| **Results File** | `-r`, `--results` | No | `results.csv` | File to save the final comparison results (matches found, when `-c` is provided). |
| **Time Filter** | `-t`, `--time-filter` | No | `0:7` | Time range for "last mitigated" filter in format `start:days`, or `all` for all timeframes (ignored with `-u`). Default `0:7` means last 7 days. |
| **Not Mitigated** | `-u`, `--unmitigated`, `--not-mitigated` | No | `False` | Fetch not mitigated (active/cumulative) vulnerabilities instead of mitigated ones. |

### Examples

**Extract Only (Last 7 days, no comparison)**
```bash
python TrackerUpdate.py -i 192.168.1.50
```

**Extract Only (All timeframes)**
```bash
python TrackerUpdate.py -i 192.168.1.50 -t all -o "all_mitigated_vulns.csv"
```

**Extract Not Mitigated Vulnerabilities**
```bash
python TrackerUpdate.py -i 192.168.1.50 -u -o "unmitigated_vulns.csv"
```

**Extract Only with Custom Output and Time Range**
```bash
python TrackerUpdate.py -i 192.168.1.50 -o "mitigated_last_30d.csv" -t 0:30
```

**Basic Run with Comparison (Last 7 days)**
```bash
python TrackerUpdate.py -i 192.168.1.50 -c "Tracker_Vulnerabilités_2025.xlsb"
```

**Custom Time Range (Last 30 days)**
```bash
python TrackerUpdate.py -i 192.168.1.50 -c "Tracker.xlsb" -t 0:30
```

**Custom Output Files**
```bash
python TrackerUpdate.py -i 192.168.1.50 -c "Tracker.xlsb" -o "raw_vulns.csv" -r "final_comparison.csv"
```

## Troubleshooting

*   **Connection Failed**: Ensure you are on the correct network and the Tenable Security Center IP address is reachable.
*   **Compare File Error**: Ensure the compare file is a valid `.xlsb`, `.xlsx`, or `.csv` file and contains a sheet named `SuiviCorrectifs` (for Excel files).
