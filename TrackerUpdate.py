import os
import urllib3
import csv
from tenable.sc import TenableSC
from datetime import datetime
import argparse
import pandas as pd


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
parser = argparse.ArgumentParser(prog='TrackerUpdate',
                                description='Tenable Security Center Mitigated Vuln Extractor and comparator (Last 7 Days by default)',
                                epilog='Example: python TrackerUpdate.py -i 192.168.1.1 -c mitigated_vulns_last_7_days.csv -o mitigated_vulns.csv -t 0:7')
parser.add_argument('-i', '--host', type=str, help='Tenable Security Center IP', required=True)
parser.add_argument('-c', '--compare', type=str, help='Compare file')
parser.add_argument('-o', '--output', type=str, default='mitigated_vulns.csv', help='Output file (default: mitigated_vulns.csv)')
parser.add_argument('-r', '--results', type=str, default='results.csv', help='Results file (default: results.csv)')
parser.add_argument('-t', '--time-filter', type=str, default='0:7', help='Time filter for vulnerabilities (default: 0:7)')
args = parser.parse_args()

# ================= ARGUMENTS CHECK =================
if not args.host:
    parser.error("-i or --host is required")
if not args.compare:
    parser.error("-c or --compare is required")

# ================= VARIABLES =================
SC_HOST = args.host
SC_COMPARE_FILE = args.compare
SC_OUTPUT_FILE = args.output
SC_RESULTS_FILE = args.results
SC_TIME_FILTER = args.time_filter

# ================= GET MITIGATED DATA =================
def get_mitigated_data(username, password):
    # Disable the annoying SSL warnings
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    display_data(f"Connecting to Tenable Security Center at {SC_HOST}...")

    try:
        sc = TenableSC(SC_HOST, ssl_verify=False)
        sc.login(username, password)
    except Exception as e:
        print(f"Connection failed: {e.args}")
        return []

    mitigated_data = []
    
    print("Querying 'Patched' vulnerabilities...")
    
    try:
        # Use tool='vulndetails' to get the granular data for every instance
        # Filter ('lastMitigated', '=', '0:7') selects vulns fixed in the last 7 days
        # Filter ('severity', '=', '2,3,4') selects Medium, High, and Critical severities
        vulns = sc.analysis.vulns(
            source='patched', 
            tool='vulndetails',
            filters=[
                ('lastMitigated', '=', SC_TIME_FILTER),
                ('severity', '=', '2,3,4')
            ]
        )
        
        count = 0
        for vuln in vulns:
            # Extract the specific fields requested
            entry = {
                'PluginID': vuln.get('pluginID', 'N/A'),
                'PluginName': vuln.get('pluginName', 'N/A'),
                'IPAddress': vuln.get('ip', 'N/A'),
                'Port': vuln.get('port', 'N/A'),
                'Protocol': vuln.get('protocol', 'N/A'),
                'NetbiosName': vuln.get('netbiosName', 'N/A'),
                'DNSName': vuln.get('dnsName', 'N/A')
            }
            mitigated_data.append(entry)
            
            count += 1
            if count % 1000 == 0:
                print(f"     ...processed {count} records...")

        sc.logout()
        return mitigated_data

    except Exception as e:
        print(f"Error retrieving vulnerabilities: {e.args}")
        sc.logout()
        return []


# ================= COMPARE FILES =================
def compare_vulns(compare_file, output_file):
    if os.path.exists(compare_file) and os.path.exists(output_file):
        print(f"Comparing {compare_file} and {output_file}...")
        # Load Excel file and rename columns to match Tenable export format
        # Added 'Statut' to usecols for filtering
        df1 = pd.read_excel(compare_file, sheet_name='SuiviCorrectifs', usecols=['Plugin', 'Plugin Name', 'IP Address', 'Port', 'Protocol', 'NetbiosName', 'DNS Name', 'Statut'], engine='pyxlsb')
        
        # Add Excel Row Number (Index starts at 0, Excel header is row 1, so data starts at row 2)
        df1['ExcelRow'] = df1.index + 2
        
        # Eliminate rows with 'Statut' == 'Terminée'
        if 'Statut' in df1.columns:
            print("Filtering out 'Terminée' status rows...")
            df1 = df1[df1['Statut'].str.lower() != 'terminée']
        
        df1 = df1.rename(columns={
            'Plugin': 'PluginID', 
            'Plugin Name': 'PluginName', 
            'IP Address': 'IPAddress', 
            'DNS Name': 'DNSName'
        })

        df2 = pd.read_csv(output_file)
        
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


def main():
    display_data("--- Tenable Security Center Mitigated Vuln Extractor and Comparator ---")

    # ================= GET USERNAME AND PASSWORD =================
    username = input("Enter Tenable Security Center username: ")
    password = input("Enter Tenable Security Center password: ")

    data = get_mitigated_data(username, password)

    if data:
        print(f"Found {len(data)} mitigated instances.")
        
        # Save to CSV for easy reading
        try:
            with open(SC_OUTPUT_FILE, 'w', newline='') as f:
                writer = csv.DictWriter(f, fieldnames=['PluginID', 'PluginName', 'IPAddress', 'Port', 'Protocol', 'NetbiosName', 'DNSName'])
                writer.writeheader()
                writer.writerows(data)
            
            print(f"Successfully saved to '{SC_OUTPUT_FILE}'")
        except IOError as e:
            print(f"Error writing to file: {e.filename}")
            
    else:
        print("No mitigated vulnerabilities found or an error occurred.")
    
    # ================= COMPARE FILES =================
    comparison = compare_vulns(SC_COMPARE_FILE, SC_OUTPUT_FILE)
    
    # Check if comparison is a DataFrame and not empty
    if comparison is not None and not comparison.empty:
        print(f"Found {len(comparison)} mitigated instances.")
        
        # Print matched Excel line numbers
        if 'ExcelRow' in comparison.columns:
            matched_lines = comparison['ExcelRow'].tolist()
            print("\nMatched Excel Line Numbers:")
            print(matched_lines)
            print("-" * 30)

        # Save to CSV for easy reading
        try:
            with open(SC_RESULTS_FILE, 'w', newline='') as f:
                # Includes ExcelRow in the output
                fieldnames = ['PluginID', 'PluginName', 'IPAddress', 'Port', 'Protocol', 'NetbiosName', 'DNSName', 'ExcelRow']
                # Filter to only existing columns just in case
                fieldnames = [col for col in fieldnames if col in comparison.columns]
                
                writer = csv.DictWriter(f, fieldnames=fieldnames, extrasaction='ignore')
                writer.writeheader()
                # iterating over DataFrame rows as dicts
                writer.writerows(comparison.to_dict('records'))
            
            print(f"Successfully saved to '{SC_RESULTS_FILE}'")
        except IOError as e:
            print(f"Error writing to file: {e.filename}")
            
    else:
        print("No mitigated vulnerabilities found or an error occurred.")

if __name__ == "__main__":
    main()