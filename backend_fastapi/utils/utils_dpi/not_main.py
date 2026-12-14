# # main.py
# import argparse
# import sys
# import os
#
# # Ensure Python can find the 'attacks' folder
# sys.path.append(os.path.dirname(os.path.abspath(__file__)))
#
# from attacks import *
#
#
# def main():
#     parser = argparse.ArgumentParser(description="Forensic Analyzer (DPI & Traffic Analysis)")
#
#     # Arguments
#     parser.add_argument("pcap", help="Path to the PCAP file")
#     parser.add_argument("attack", choices=["rudy", "slowloris", "slowread", "sqli", "portscan", "bruteforce", "all"],
#                         help="Which attack detection to run")
#
#     args = parser.parse_args()
#
#     # Map the argument string to the actual function
#     analyzers = {
#         "rudy": analyze_rudy,
#         "slowloris": analyze_slowloris,
#         "slowread": analyze_slowread,
#         "sqli": analyze_sqli,
#         "portscan": analyze_port_scan,
#         "bruteforce": analyze_brute_force
#     }
#
#     print(f"[*] Starting Forensic Analysis on: {args.pcap}")
#
#     if args.attack == "all":
#         for name, func in analyzers.items():
#             print(f"\n--- Running {name.upper()} Module ---")
#             func(args.pcap)
#     else:
#         print(f"\n--- Running {args.attack.upper()} Module ---")
#         analyzers[args.attack](args.pcap)
#
#
# if __name__ == "__main__":
#     main()