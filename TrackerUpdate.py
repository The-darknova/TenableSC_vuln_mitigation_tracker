import os
import urllib3
import csv
import getpass
from tenable.sc import TenableSC
from datetime import datetime
import argparse
import pandas as pd


# Monkeypatch pyxlsb if installed to handle sheets missing the DIMENSION record
try:
    import pyxlsb.worksheet
    from collections import namedtuple
    _Dim = namedtuple('Dimension', ['r', 'h', 'c', 'w'])
    _orig_pyxlsb_rows = pyxlsb.worksheet.Worksheet.rows
    def _patched_pyxlsb_rows(self, sparse=False):
        if self.dimension is None:
            self.dimension = _Dim(0, 1048576, 0, 16384)
        return _orig_pyxlsb_rows(self, sparse=sparse)
    pyxlsb.worksheet.Worksheet.rows = _patched_pyxlsb_rows
except Exception:
    pass

try:
    from python_calamine import load_workbook as calamine_load_workbook
    CALAMINE_AVAILABLE = True
except ImportError:
    CALAMINE_AVAILABLE = False


# ================= DISPLAY FUNCTIONS IN BOXES =================
def display_data(data):
    # Normalize data to have consistent columns
    if isinstance(data, str):
        lines = data.split('\n')
    else:
        lines = [str(line) for line in data]
    
    # Calculate box width
    if not lines:
        max_length = 10
    else:
        max_length = max(len(line) for line in lines)
    # Print box
    border = '#' * (max_length + 4)
    print(border)
    for line in lines:
        print(f"# {line.ljust(max_length)} #")
    print(border)

# ================= ARGUMENTS =================
def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        prog='TrackerUpdate',
        description='Tenable Security Center Mitigated Vuln Extractor and optional comparator (Last 7 Days by default)',
        epilog='Examples:\n'
               '  Extract mitigated (7d):   python TrackerUpdate.py -i 192.168.1.1 -o mitigated_vulns.csv -t 0:7\n'
               '  Extract all mitigated:    python TrackerUpdate.py -i 192.168.1.1 -o mitigated_vulns.csv -t all\n'
               '  Extract not mitigated:    python TrackerUpdate.py -i 192.168.1.1 -u -o unmitigated_vulns.csv\n'
               '  With compare:             python TrackerUpdate.py -i 192.168.1.1 -c tracker.xlsb -o mitigated_vulns.csv -t 0:7',
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument('-i', '--host', type=str, help='Tenable Security Center IP or hostname', required=True)
    parser.add_argument('-c', '--compare', type=str, default=None, help='Optional compare file; if omitted, only stores vulnerabilities')
    parser.add_argument('-o', '--output', type=str, default=None, help='Output file (default: mitigated_vulns.csv, or unmitigated_vulns.csv with -u)')
    parser.add_argument('-r', '--results', type=str, default='results.csv', help='Results file when comparing (default: results.csv)')
    parser.add_argument('-t', '--time-filter', type=str, default='0:7', help='Time filter for mitigated vulnerabilities (e.g. 0:7, or "all" for all timeframes; ignored with -u; default: 0:7)')
    parser.add_argument('-u', '--unmitigated', '--not-mitigated', action='store_true', dest='unmitigated', help='Fetch not mitigated (active/cumulative) vulnerabilities instead of mitigated ones')
    parser.add_argument('--debug', action='store_true', help='Print raw Tenable.sc field keys from the first vulnerability record')
    return parser.parse_args(argv)


OUTPUT_COLUMNS = [
    'PluginID',
    'PluginName',
    'Family',
    'Severity',
    'VPRScore',
    'IPAddress',
    'NetbiosName',
    'DNSName',
    'MACAddress',
    'Port',
    'Protocol',
    'Repository',
    'CVSSv3Score',
    'ExploitAvailable',
    'CVE',
    'PreviouslyMitigated',
    'FirstDiscovered',
    'LastSeen',
    'LastMitigated',
]


def _extract_name(val):
    if isinstance(val, dict):
        return val.get('name') or 'N/A'
    return val if val not in (None, '') else 'N/A'


def _format_cve(val):
    if isinstance(val, list):
        return ', '.join(str(item) for item in val) if val else 'N/A'
    return val if val not in (None, '') else 'N/A'


def _format_timestamp(val):
    if val in (None, '', '-1', -1, '0', 0):
        return 'N/A'
    try:
        ts = int(val)
        if ts <= 0:
            return 'N/A'
        return datetime.fromtimestamp(ts).strftime('%Y-%m-%d %H:%M:%S')
    except (ValueError, TypeError, OSError):
        return str(val)


def _format_bool_flag(val):
    if val in (None, ''):
        return 'N/A'
    normalized = str(val).strip().lower()
    if normalized in ('1', 'true', 'yes'):
        return 'Yes'
    if normalized in ('0', 'false', 'no'):
        return 'No'
    return str(val)


def _first_valid_timestamp(vuln, *keys):
    for key in keys:
        formatted = _format_timestamp(vuln.get(key))
        if formatted != 'N/A':
            return formatted
    return 'N/A'


# ================= GET VULNERABILITIES DATA =================
def get_vulns_data(sc_host, time_filter, username, password, unmitigated=False, debug=False):
    # Disable the annoying SSL warnings
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    display_data(f"Connecting to Tenable Security Center at {sc_host}...")

    sc_url = sc_host if sc_host.startswith(('http://', 'https://')) else f"https://{sc_host}"

    try:
        with TenableSC(url=sc_url, username=username, password=password, ssl_verify=False) as sc:
            vulns_data = []

            source = 'cumulative' if unmitigated else 'patched'
            if unmitigated:
                print("Querying 'Cumulative' (not mitigated) vulnerabilities...")
            else:
                print("Querying 'Patched' (mitigated) vulnerabilities...")

            # Use tool='vulndetails' to get the granular data for every instance
            # Filter ('severity', '=', '2,3,4') selects Medium, High, and Critical severities
            # Filter ('lastMitigated', '=', ...) only applies to 'patched' source and is omitted for 'all'
            filters = [('severity', '=', '2,3,4')]
            if not unmitigated and time_filter and time_filter.strip().lower() != 'all':
                filters.insert(0, ('lastMitigated', '=', time_filter.strip()))

            vulns = sc.analysis.vulns(
                source=source,
                tool='vulndetails',
                filters=filters
            )
            
            count = 0
            for vuln in vulns:
                if debug and count == 0:
                    print(f"[DEBUG] Raw Tenable.sc record keys: {sorted(vuln.keys())}")
                entry = {
                    'PluginID': vuln.get('pluginID') or 'N/A',
                    'PluginName': vuln.get('pluginName') or 'N/A',
                    'Family': _extract_name(vuln.get('family')),
                    'Severity': _extract_name(vuln.get('severity')),
                    'VPRScore': vuln.get('vprScore') if vuln.get('vprScore') not in (None, '') else 'N/A',
                    'IPAddress': vuln.get('ip') or 'N/A',
                    'NetbiosName': vuln.get('netbiosName') or 'N/A',
                    'DNSName': vuln.get('dnsName') or 'N/A',
                    'MACAddress': vuln.get('macAddress') or 'N/A',
                    'Port': vuln.get('port') if vuln.get('port') not in (None, '') else 'N/A',
                    'Protocol': vuln.get('protocol') or 'N/A',
                    'Repository': _extract_name(vuln.get('repository')),
                    'CVSSv3Score': vuln.get('cvssV3BaseScore') if vuln.get('cvssV3BaseScore') not in (None, '') else 'N/A',
                    'ExploitAvailable': vuln.get('exploitAvailable') or 'N/A',
                    'CVE': _format_cve(vuln.get('cve')),
                    'PreviouslyMitigated': _format_bool_flag(vuln.get('hasBeenMitigated')),
                    'FirstDiscovered': _first_valid_timestamp(vuln, 'firstDiscovered', 'firstSeen'),
                    'LastSeen': _first_valid_timestamp(vuln, 'lastSeen'),
                    'LastMitigated': _first_valid_timestamp(vuln, 'lastMitigated', 'mitigatedOn'),
                }
                vulns_data.append(entry)
                
                count += 1
                if count % 1000 == 0:
                    print(f"     ...processed {count} records...")

            return vulns_data

    except Exception as e:
        print(f"Error connecting or retrieving vulnerabilities: {e}")
        return []


def load_with_calamine(file_path, target_sheet='SuiviCorrectifs', usecols=None):
    wb = calamine_load_workbook(file_path)
    sheet_name = None
    # Look for exact or case-insensitive match
    for name in wb.sheet_names:
        if name.strip().lower() == target_sheet.strip().lower():
            sheet_name = name
            break
    if sheet_name is None and wb.sheet_names:
        sheet_name = wb.sheet_names[0]

    sheet = wb.get_sheet_by_name(sheet_name)
    data = sheet.to_python(skip_empty_area=False)
    if not data:
        return pd.DataFrame()

    headers = [str(col).strip() if col is not None else '' for col in data[0]]
    df = pd.DataFrame(data[1:], columns=headers)
    if usecols:
        existing_cols = [c for c in usecols if c in df.columns]
        if existing_cols:
            df = df[existing_cols]
    return df


def load_tracker(compare_file, sheet_name='SuiviCorrectifs'):
    cols = ['Plugin', 'Plugin Name', 'IP Address', 'Port', 'Protocol', 'NetbiosName', 'DNS Name', 'Statut']
    ext = os.path.splitext(compare_file)[1].lower()

    if ext == '.csv':
        return pd.read_csv(compare_file, sep=None, engine='python', usecols=lambda c: c in cols)

    # 1. Try python-calamine direct loader first (native, fast, immune to missing dimension headers)
    if CALAMINE_AVAILABLE:
        try:
            return load_with_calamine(compare_file, target_sheet=sheet_name, usecols=cols)
        except Exception as e:
            print(f"Calamine direct loader notice: {e}, trying pandas engines...")

    # 2. Try pandas read_excel with available engines
    if ext == '.xlsb':
        engines = ['calamine', 'pyxlsb', None]
    elif ext in ['.xlsx', '.xlsm']:
        engines = ['openpyxl', 'calamine', None]
    else:
        engines = [None, 'openpyxl', 'calamine', 'pyxlsb']

    last_error = None
    for engine in engines:
        try:
            kwargs = {'sheet_name': sheet_name, 'usecols': lambda c: c in cols}
            if engine is not None:
                kwargs['engine'] = engine
            return pd.read_excel(compare_file, **kwargs)
        except Exception as e:
            last_error = e
            continue

    # Fallback to reading first sheet if named sheet fails
    for engine in engines:
        try:
            kwargs = {'usecols': lambda c: c in cols}
            if engine is not None:
                kwargs['engine'] = engine
            return pd.read_excel(compare_file, **kwargs)
        except Exception:
            continue

    if last_error:
        raise last_error
    raise ValueError(f"Could not read tracker file: {compare_file}")


# ================= COMPARE FILES =================
def compare_vulns(compare_file, output_file):
    if os.path.exists(compare_file) and os.path.exists(output_file):
        print(f"Comparing {compare_file} and {output_file}...")
        # Load tracker file and rename columns to match Tenable export format
        # Added 'Statut' to usecols for filtering
        try:
            df1 = load_tracker(compare_file, sheet_name='SuiviCorrectifs')
        except Exception as e:
            print(f"Error loading tracker file {compare_file}: {e}")
            return None
        
        # Add Excel Row Number (Index starts at 0, Excel header is row 1, so data starts at row 2)
        df1['ExcelRow'] = df1.index + 2
        
        # Eliminate rows with 'Statut' == 'Terminée'
        if 'Statut' in df1.columns:
            print("Filtering out 'Terminée' status rows...")
            df1 = df1[df1['Statut'].fillna('').astype(str).str.strip().str.lower() != 'terminée']
        
        df1 = df1.rename(columns={
            'Plugin': 'PluginID', 
            'Plugin Name': 'PluginName', 
            'IP Address': 'IPAddress', 
            'DNS Name': 'DNSName'
        })

        df2 = pd.read_csv(output_file, sep=';')
        
        display_data("--- Tracker Head (Renamed) ---")
        print(df1.head())
        display_data("--- New Data Head ---")
        print(df2.head())

        # Find identical rows (intersection)
        # Using 'inner' join on specific columns to find matches based on PluginID, IPAddress, and Port
        # Suffixes _x (Excel) and _y (New Data) will be created for overlapping columns not in 'on'
        try:
            comparison = pd.merge(df1, df2, on=['PluginID', 'IPAddress', 'Port'], how='inner', suffixes=('', '_new'))
            
            # We want to keep the original Excel columns (which now have no suffix) and drop the new ones
            # Or if we want to update with new data, we would take _new.            
            # Identify columns with '_new' suffix and drop them
            cols_to_drop = [col for col in comparison.columns if col.endswith('_new')]
            comparison = comparison.drop(columns=cols_to_drop)
            
            return comparison
        except Exception as e:
            print(f"Error during comparison merge: {e}")
            return None
    else:
        print(f"Error: {compare_file} or {output_file} does not exist.")
        return None


def save_mitigated_data(data, output_file):
    output_dir = os.path.dirname(output_file)
    if output_dir:
        os.makedirs(output_dir, exist_ok=True)
    with open(output_file, 'w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(
            f,
            fieldnames=OUTPUT_COLUMNS,
            delimiter=';',
            extrasaction='ignore'
        )
        writer.writeheader()
        writer.writerows(data)


def main(argv=None):
    args = parse_args(argv)
    sc_host = args.host
    sc_compare_file = args.compare
    sc_unmitigated = args.unmitigated
    sc_output_file = args.output or ('unmitigated_vulns.csv' if sc_unmitigated else 'mitigated_vulns.csv')
    sc_results_file = args.results
    sc_time_filter = args.time_filter
    vuln_label = 'not mitigated' if sc_unmitigated else 'mitigated'

    display_data("--- Tenable Security Center Vuln Extractor and Comparator ---")

    # ================= GET USERNAME AND PASSWORD =================
    username = input("Enter Tenable Security Center username: ")
    password = getpass.getpass("Enter Tenable Security Center password: ")

    data = get_vulns_data(sc_host, sc_time_filter, username, password, unmitigated=sc_unmitigated, debug=args.debug)

    if not data:
        print(f"No {vuln_label} vulnerabilities found or an error occurred.")
        return

    print(f"Found {len(data)} {vuln_label} instances.")

    # Save to CSV for easy reading
    try:
        save_mitigated_data(data, sc_output_file)
        print(f"Successfully saved to '{sc_output_file}'")
    except IOError as e:
        print(f"Error writing to file: {e.filename}")
        return

    # ================= COMPARE FILES (OPTIONAL) =================
    if not sc_compare_file:
        print("No compare file specified. Skipping comparison.")
        return

    comparison = compare_vulns(sc_compare_file, sc_output_file)

    # Check if comparison is a DataFrame and not empty
    if comparison is not None and not comparison.empty:
        print(f"Found {len(comparison)} matched instances.")

        # Print matched Excel line numbers
        if 'ExcelRow' in comparison.columns:
            matched_lines = comparison['ExcelRow'].tolist()
            print("\nMatched Excel Line Numbers:")
            print(f"[{'; '.join(map(str, matched_lines))}]")
            print("-" * 30)

        # Save to CSV for easy reading (semicolon separated)
        try:
            results_dir = os.path.dirname(sc_results_file)
            if results_dir:
                os.makedirs(results_dir, exist_ok=True)
            with open(sc_results_file, 'w', newline='', encoding='utf-8') as f:
                # Includes ExcelRow in the output
                fieldnames = ['PluginID', 'PluginName', 'IPAddress', 'Port', 'Protocol', 'NetbiosName', 'DNSName', 'ExcelRow']
                # Filter to only existing columns just in case
                fieldnames = [col for col in fieldnames if col in comparison.columns]

                writer = csv.DictWriter(f, fieldnames=fieldnames, delimiter=';', extrasaction='ignore')
                writer.writeheader()
                # iterating over DataFrame rows as dicts
                writer.writerows(comparison.to_dict('records'))

            print(f"Successfully saved to '{sc_results_file}'")
        except IOError as e:
            print(f"Error writing to file: {e.filename}")
    else:
        print("No matching vulnerabilities found or an error occurred during comparison.")


if __name__ == "__main__":
    main()