#!/usr/bin/env python3
"""
Shielding Lives Demo Launcher
============================
Interactive demo launcher for three-tier architecture demonstration
Provides scenario selection and automated demo execution
"""

import subprocess
import time
import threading
import sys
import os
import signal
import atexit

# Add project root to path
sys.path.insert(0, os.path.dirname(__file__))

from main import C, banner, section, step

class DemoLauncher:
    def __init__(self):
        self.processes = {}
        self.cleanup_registered = False
        self.register_cleanup()
        
    def register_cleanup(self):
        """Register cleanup function for graceful shutdown"""
        if not self.cleanup_registered:
            atexit.register(self.cleanup)
            signal.signal(signal.SIGINT, self.signal_handler)
            signal.signal(signal.SIGTERM, self.signal_handler)
            self.cleanup_registered = True
    
    def signal_handler(self, signum, frame):
        """Handle shutdown signals"""
        print(f"\n{C.warning('Demo interrupted. Cleaning up...')}")
        self.cleanup()
        sys.exit(0)
    
    def start_edge_gateway(self):
        """Start edge gateway in background"""
        print(f"\n{C.info('Starting Edge Gateway (Terminal B)...')}")
        try:
            self.processes['edge'] = subprocess.Popen([
                sys.executable, 'edge.py'
            ], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            time.sleep(3)  # Let edge server start
            return True
        except Exception as e:
            print(f"{C.error('Failed to start edge gateway: ' + str(e))}")
            return False
        
    def start_central_server(self):
        """Start central hospital server in background"""
        print(f"\n{C.info('Starting Central Hospital Server (Terminal C)...')}")
        try:
            self.processes['server'] = subprocess.Popen([
                sys.executable, 'server.py'
            ], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            time.sleep(3)  # Let server start
            return True
        except Exception as e:
            print(f"{C.error('Failed to start central server: ' + str(e))}")
            return False
    
    def run_scenario(self, scenario: str):
        """Run specific demo scenario"""
        banner()
        print(f"\n{C.BOLD}🎬 DEMO SCENARIO: {scenario.upper()}{C.RESET}")
        print("=" * 70)
        
        # Clean up any existing processes first
        self.cleanup()
        time.sleep(1)
        
        # Start backend services
        if not self.start_edge_gateway():
            return False
        if not self.start_central_server():
            return False
        
        time.sleep(3)  # Give services more time to fully start
        
        # Display scenario information
        self.display_scenario_info(scenario)
        
        # Run client scenario
        print(f"\n{C.info('📱 Executing IoMT Client (Terminal A)...')}")
        print(f"{C.DIM}─" * 70 + C.RESET)
        
        try:
            result = subprocess.run([
                sys.executable, 'client.py', '--scenario', scenario
            ], capture_output=True, text=True, timeout=30)
            
            print(result.stdout)
            if result.stderr:
                print(f"{C.error('Client errors: ' + result.stderr)}")
            
            success = result.returncode == 0
            
        except subprocess.TimeoutExpired:
            print(f"{C.warning('Client operation timed out')}")
            success = False
        except Exception as e:
            print(f"{C.error('Client execution failed: ' + str(e))}")
            success = False
        
        # Cleanup
        time.sleep(2)
        self.cleanup()
        
        return success
    
    def display_scenario_info(self, scenario: str):
        """Display information about the selected scenario"""
        scenarios = {
            "normal": {
                "title": "Quantum-Hybrid Handshake",
                "description": "Demonstrates dual RSA+Kyber key wrapping",
                "features": ["Post-Quantum Security", "Legacy Compatibility", "Dual-Wrap Protection"]
            },
            "congested": {
                "title": "Adaptive Handshake",
                "description": "MTU-aware Kyber level selection with compression",
                "features": ["Network Congestion Detection", "Automatic Kyber Switching", "Compression Optimization"]
            },
            "emergency": {
                "title": "Edge-Assisted Decapsulation",
                "description": "Battery preservation through edge offloading",
                "features": ["Battery Savings", "Edge Processing", "Emergency Reliability"]
            },
            "mobile": {
                "title": "Mobile Network (4G LTE)",
                "description": "Telemedicine over mobile networks",
                "features": ["4G Network Adaptation", "Low Bandwidth Optimization", "Remote Healthcare"]
            }
        }
        
        info = scenarios.get(scenario, scenarios["normal"])
        
        print(f"\n{C.header('📋 Scenario Information')}")
        print(f"  {C.BOLD}Title:{C.RESET} {info['title']}")
        print(f"  {C.BOLD}Description:{C.RESET} {info['description']}")
        print(f"  {C.BOLD}Key Features:{C.RESET}")
        for feature in info['features']:
            print(f"    • {C.GREEN}✓{C.RESET} {feature}")
    
    def run_all_scenarios(self):
        """Run all demo scenarios sequentially"""
        scenarios = ["normal", "congested", "emergency", "mobile"]
        
        banner()
        print(f"\n{C.BOLD}🎭 RUNNING ALL SCENARIOS{C.RESET}")
        print("=" * 70)
        
        results = {}
        
        for i, scenario in enumerate(scenarios, 1):
            print(f"\n{C.header(f'Scenario {i}/4: {scenario.upper()}')}")
            
            success = self.run_scenario(scenario)
            results[scenario] = success
            
            if success:
                print(f"\n{C.success('✓ Scenario completed successfully')}")
            else:
                print(f"\n{C.error('✗ Scenario failed')}")
            
            if i < len(scenarios):
                input(f"\n{C.info('Press Enter to continue to next scenario...')}")
        
        # Display summary
        self.display_scenario_summary(results)
    
    def display_scenario_summary(self, results: dict):
        """Display summary of all scenario results"""
        banner()
        print(f"\n{C.BOLD}📊 DEMO SUMMARY{C.RESET}")
        print("=" * 70)
        
        print(f"\n{'Scenario':<20} {'Status':<15} {'Result'}")
        print(f"{'─' * 20} {'─' * 15} {'─' * 20}")
        
        for scenario, success in results.items():
            status = "SUCCESS" if success else "FAILED"
            result = f"{C.GREEN}✓{C.RESET}" if success else f"{C.RED}✗{C.RESET}"
            print(f"{scenario:<20} {status:<15} {result}")
        
        total_success = sum(results.values())
        total_scenarios = len(results)
        
        print(f"\n{C.BOLD}Overall Result:{C.RESET} {total_success}/{total_scenarios} scenarios successful")
        
        if total_success == total_scenarios:
            print(f"{C.success('🎉 All scenarios completed successfully!')}")
            print(f"{C.info('Shielding Lives demo is ready for presentation')}")
        else:
            print(f"{C.warning('Some scenarios failed. Check logs for details.')}")
    
    def cleanup(self):
        """Clean up background processes"""
        for name, process in self.processes.items():
            if process.poll() is None:
                try:
                    process.terminate()
                    process.wait(timeout=5)
                    msg = f'Cleaned up {name} process'
                    print(f"{C.info(msg)}")
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
                    msg = f'Force killed {name} process'
                    print(f"{C.warning(msg)}")
                except Exception as e:
                    error_msg = f"Error cleaning up {name}: {str(e)}"
                    print(f"{C.error(error_msg)}")
        
        self.processes.clear()

def display_menu():
    """Display the demo menu"""
    banner()
    print(f"\n{C.BOLD}🛡️  Shielding Lives - Three-Tier Demo Launcher{C.RESET}")
    print("=" * 70)
    print(f"\n{C.BOLD}Available Demo Scenarios:{C.RESET}")
    print(f"  {C.GREEN}1.{C.RESET} Quantum-Hybrid Handshake (Normal Network)")
    print(f"     • Dual RSA+Kyber key wrapping demonstration")
    print(f"     • Post-quantum security with legacy compatibility")
    print()
    print(f"  {C.YELLOW}2.{C.RESET} Adaptive Handshake (Congested Network)")
    print(f"     • MTU-aware Kyber level selection")
    print(f"     • Automatic compression and optimization")
    print()
    print(f"  {C.RED}3.{C.RESET} Edge-Assisted Decapsulation (Emergency)")
    print(f"     • Battery preservation through edge offloading")
    print(f"     • Heavy crypto operations on edge gateway")
    print()
    print(f"  {C.BLUE}4.{C.RESET} Mobile Network (4G LTE Telemedicine)")
    print(f"     • Low bandwidth optimization")
    print(f"     • Remote healthcare scenarios")
    print()
    print(f"  {C.PURPLE}5.{C.RESET} {C.BOLD}Run All Scenarios{C.RESET}")
    print(f"     • Complete demonstration sequence")
    print(f"     • Perfect for client presentations")
    print()
    print(f"  {C.DIM}0.{C.RESET} Exit")

def main():
    launcher = DemoLauncher()
    
    while True:
        display_menu()
        
        try:
            choice = input(f"\n{C.BOLD}Select scenario (0-5):{C.RESET} ").strip()
            
            if choice == "0":
                print(f"\n{C.info('Exiting demo launcher...')}")
                break
            elif choice == "1":
                launcher.run_scenario("normal")
            elif choice == "2":
                launcher.run_scenario("congested")
            elif choice == "3":
                launcher.run_scenario("emergency")
            elif choice == "4":
                launcher.run_scenario("mobile")
            elif choice == "5":
                launcher.run_all_scenarios()
            else:
                print(f"{C.error('Invalid choice. Please select 0-5.')}")
            
            if choice != "0":
                input(f"\n{C.info('Press Enter to return to menu...')}")
                
        except KeyboardInterrupt:
            print(f"\n{C.warning('Demo interrupted. Cleaning up...')}")
            launcher.cleanup()
            break
        except Exception as e:
            print(f"{C.error('Error: ' + str(e))}")
            launcher.cleanup()

if __name__ == "__main__":
    main()
