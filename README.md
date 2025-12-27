# TenableAutomator

A Python utility to automate the extraction of mitigated vulnerabilities from Tenable.sc and compare them against an existing Excel tracking sheet.

## Features

*   **Fetch Mitigated Vulnerabilities**: Connects to Tenable.sc API to retrieve vulnerabilities mitigated within a specified timeframe (default: last 7 days).
*   **Tracker Comparison**: Compares the retrieved data against an Excel tracker (`.xlsb`) to identify which tracked vulnerabilities have been fixed.
*   **Filtering**: Automatically filters out already closed status ("Terminée") from the tracker during comparison.
*   **Results Export**: Generates CSV reports of the findings.

## Prerequisites

*   Python 3.x
*   Access to a Tenable.sc instance (Host IP, Username, Password)
*   Network visibility to the Tenable.sc host

## Installation

1.  Clone the repository and navigate to the directory:
    ```bash
    cd TenableAutomator
    ```

2.  Install the required dependencies:
    ```bash
    pip install -r requirements.txt
    ```

## Usage

Run the script using python. You will be prompted for your Tenable.sc credentials securely.

```bash
python TrackerUpdate.py -i <TENABLE_HOST> -c <TRACKER_FILE> [options]
```

### Arguments

| Argument | Flag | Required | Default | Description |
| :--- | :--- | :---: | :--- | :--- |
| **Host** | `-i`, `--host` | Yes | - | IP address or hostname of the Tenable.sc server. |
| **Compare File** | `-c`, `--compare` | Yes | - | Path to the Excel tracking file (`.xlsb`). |
| **Output File** | `-o`, `--output` | No | `mitigated_vulns.csv` | File to save the raw mitigated vulnerabilities fetched from Tenable. |
| **Results File** | `-r`, `--results` | No | `results.csv` | File to save the final comparison results (matches found). |
| **Time Filter** | `-t`, `--time-filter` | No | `0:7` | Time range for "last mitigated" filter in format `start:days`. Default `0:7` means last 7 days. |

### Examples

**Basic Run (Last 7 days)**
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

*   **Connection Failed**: Ensure you are on the correct network (VPN connected if necessary) and the IP address is reachable.
*   **Compare File Error**: Ensure the compare file is a valid `.xlsb` Excel file and contains a sheet named `SuiviCorrectifs`.
