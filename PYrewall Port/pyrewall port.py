import tkinter as tk
from tkinter import ttk, messagebox
import random
import time
# We no longer need playsound or threading.

# --- Helper Functions for Color Fading ---
def hex_to_rgb(hex_color):
    """Converts a hex color string to an RGB tuple."""
    hex_color = hex_color.lstrip('#')
    return tuple(int(hex_color[i:i+2], 16) for i in (0, 2, 4))

def rgb_to_hex(rgb_color):
    """Converts an RGB tuple to a hex color string."""
    return f"#{rgb_color[0]:02x}{rgb_color[1]:02x}{rgb_color[2]:02x}"

def interpolate_rgb(start_rgb, end_rgb, step, total_steps):
    """Interpolates between two RGB colors to create a gradient step."""
    r = int(start_rgb[0] + (end_rgb[0] - start_rgb[0]) * (step / total_steps))
    g = int(start_rgb[1] + (end_rgb[1] - start_rgb[1]) * (step / total_steps))
    b = int(start_rgb[2] + (end_rgb[2] - start_rgb[2]) * (step / total_steps))
    return (r, g, b)

# --- Game Data and Logic ---

# Define the data structure for a network packet
def generate_packet():
    """Generates a random incoming network packet."""
    packets = [
        {'port': 80, 'protocol': 'TCP', 'type': 'HTTP Traffic', 'risk': 'LOW'},
        {'port': 443, 'protocol': 'TCP', 'type': 'HTTPS Traffic', 'risk': 'LOW'},
        {'port': 22, 'protocol': 'TCP', 'type': 'SSH Access', 'risk': 'MEDIUM'},
        {'port': 23, 'protocol': 'TCP', 'type': 'Telnet (Insecure)', 'risk': 'HIGH'},
        {'port': 21, 'protocol': 'TCP', 'type': 'FTP Data', 'risk': 'MEDIUM'},
        {'port': 25, 'protocol': 'TCP', 'type': 'SMTP (Email)', 'risk': 'MEDIUM'},
        {'port': 53, 'protocol': 'UDP', 'type': 'DNS Query', 'risk': 'LOW'},
        # Additional packets to increase game complexity and variety
        {'port': 5432, 'protocol': 'TCP', 'type': 'PostgreSQL DB Access', 'risk': 'MEDIUM'},
        {'port': 3389, 'protocol': 'TCP', 'type': 'Remote Desktop Protocol', 'risk': 'HIGH'},
        {'port': 1433, 'protocol': 'TCP', 'type': 'MS SQL Server', 'risk': 'MEDIUM'},
        {'port': 137, 'protocol': 'UDP', 'type': 'NetBIOS Name Service', 'risk': 'HIGH'},
        {'port': 8080, 'protocol': 'TCP', 'type': 'Proxy/Web Server', 'risk': 'LOW'},
        {'port': 5060, 'protocol': 'UDP', 'type': 'SIP (VoIP)', 'risk': 'LOW'},
        {'port': 135, 'protocol': 'TCP', 'type': 'Microsoft EPMAP', 'risk': 'HIGH'},
        {'port': 445, 'protocol': 'TCP', 'type': 'SMB (File Sharing)', 'risk': 'MEDIUM'},
        {'port': 5555, 'protocol': 'TCP', 'type': 'Unregistered Backdoor', 'risk': 'CRITICAL'},
        {'port': 6667, 'protocol': 'TCP', 'type': 'IRC (Suspicious)', 'risk': 'HIGH'},
        {'port': 31337, 'protocol': 'TCP', 'type': 'Backdoor (High Risk)', 'risk': 'CRITICAL'},
        {'port': 9999, 'protocol': 'UDP', 'type': 'Malicious Flood Packet', 'risk': 'CRITICAL'},
    ]
    
    packet = random.choice(packets)
    
    packet['src_ip'] = f"{random.randint(1, 255)}.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(0, 255)}"
    packet['dst_ip'] = "192.168.1.100"
    
    return packet

# Define the firewall rules from the image
# A key concept in network security is that rules are processed from top to bottom.
# The first rule that a packet matches determines its fate.
FIREWALL_RULES = [
    # This rule allows standard web traffic.
    {'action': 'ALLOW', 'port': 80, 'protocol': 'TCP', 'name': 'HTTP Traffic'},
    # This rule allows secure web traffic.
    {'action': 'ALLOW', 'port': 443, 'protocol': 'TCP', 'name': 'HTTPS Traffic'},
    # This rule explicitly blocks an insecure protocol to prevent vulnerabilities.
    {'action': 'BLOCK', 'port': 23, 'protocol': 'TCP', 'name': 'Telnet (Insecure)'},
    # This rule allows secure remote access.
    {'action': 'ALLOW', 'port': 22, 'protocol': 'TCP', 'name': 'SSH Access'},
    # New rules to handle the expanded packet list
    {'action': 'ALLOW', 'port': 5432, 'protocol': 'TCP', 'name': 'PostgreSQL'},
    {'action': 'BLOCK', 'port': 3389, 'protocol': 'TCP', 'name': 'RDP (High Risk)'},
    {'action': 'ALLOW', 'port': 1433, 'protocol': 'TCP', 'name': 'MS SQL Server'},
    {'action': 'BLOCK', 'port': 137, 'protocol': 'UDP', 'name': 'NetBIOS (Insecure)'},
    {'action': 'BLOCK', 'port': 5555, 'protocol': 'TCP', 'name': 'Unregistered Port Block'},
    {'action': 'BLOCK', 'port': 9999, 'protocol': 'UDP', 'name': 'Flood Attack Prevention'},
]

class Game:
    """Manages the game state, score, and metrics."""
    def __init__(self):
        self.score = 0
        self.threat_level = 0
        self.threats_blocked = 0
        self.legitimate_allowed = 0
        self.wrong_decisions = 0
        self.total_processed = 0
        self.current_packet = None
        self.rules = FIREWALL_RULES.copy()

    def get_correct_action(self):
        """
        Determines the correct action based on the firewall rules.

        The logic here simulates how a real firewall works:
        - It iterates through the rules in the order they are defined.
        - If a packet's port and protocol match a rule, that rule's action is returned immediately.
        - If no rules match after checking all of them, the default action is to 'BLOCK' the packet.
        """
        if not self.current_packet:
            return None
        
        for rule in self.rules:
            if self.current_packet['port'] == rule['port'] and self.current_packet['protocol'] == rule['protocol']:
                return rule['action']
        
        return 'BLOCK' # Default action if no rules match

    def update_metrics(self, player_decision):
        """
        Updates game stats based on the player's decision.

        This function handles the consequences of a correct or incorrect decision.
        - A correct decision increases the score by 10 points and reduces the threat level.
        - An incorrect decision decreases the score by 5 points (with a minimum of 0) and
          increases the threat level. The increase in threat level depends on the risk
          level of the packet, simulating a more severe breach for riskier packets.
        """
        if not self.current_packet:
            return
            
        self.total_processed += 1
        correct_action = self.get_correct_action()
        packet_risk = self.current_packet['risk']
        
        if player_decision == correct_action:
            self.score += 10
            # Reduce threat level by 1% for a correct decision
            self.threat_level = max(0, self.threat_level - 1)
            if correct_action == 'BLOCK':
                self.threats_blocked += 1
            else:
                self.legitimate_allowed += 1
            return "✅ Correct Decision!"
        else:
            self.score = max(0, self.score - 5)
            self.wrong_decisions += 1
            # Increase threat level based on the risk of the failed packet.
            if packet_risk == 'CRITICAL':
                self.threat_level += 30
            elif packet_risk == 'HIGH':
                self.threat_level += 20
            elif packet_risk == 'MEDIUM':
                self.threat_level += 10
            else:
                self.threat_level += 5
            
            # Find the matching rule if one exists, otherwise use the default block explanation
            rule_explanation = "The default policy is to block traffic that doesn't match any rule."
            for rule in self.rules:
                if self.current_packet['port'] == rule['port'] and self.current_packet['protocol'] == rule['protocol']:
                    rule_explanation = f"It should have been {correct_action}ed because it matches rule: '{rule['name']}'."
                    break

            return f"❌ Incorrect Decision! {rule_explanation}"

    def reset_system(self):
        """Resets the game to its initial state."""
        self.score = 0
        self.threat_level = 0
        self.threats_blocked = 0
        self.legitimate_allowed = 0
        self.wrong_decisions = 0
        self.total_processed = 0
        self.current_packet = None

# --- GUI Application ---
class FirewallFrenzyGUI:
    def __init__(self, master):
        self.master = master
        self.master.title("Firewall Frenzy: Port Patrol")
        self.master.geometry("1000x700")
        self.master_bg_color = "#0A192F"
        self.frame_bg_color = "#1A1A2E"
        self.label_bg_color = "#1A1A2E"
        self.master.configure(bg=self.master_bg_color)  # Deep blue background for a futuristic feel
        self.game = Game()
        self.style = ttk.Style()
        self.setup_styles()
        self.create_widgets()
        
        # This list now contains only the widgets that need to have their background
        # color changed, and they are now of type `tk.Frame` or `tk.Label`.
        self.flashable_widgets = [
            self.main_frame,
            self.instructions_frame,
            self.header_frame,
            self.score_label,
            self.threat_label,
            self.timer_label,
            self.content_frame,
            self.metrics_frame,
            self.packet_frame,
            self.rules_frame,
            self.result_label
        ]
        
        self.process_next_packet()

    def setup_styles(self):
        """Configures the look and feel of the GUI with a futuristic theme."""
        self.style.theme_create("futuristic_theme", parent="alt", settings={
            # General frames and containers
            # We will use tk.Frame for the main containers so we can change the background color
            # dynamically for the fade effect.
            # "TFrame": {"configure": {"background": self.frame_bg_color, "relief": "solid", "borderwidth": 1, "padding": 10}},
            # Standard labels with a glowing effect
            # --- FONT CHANGE: Changed font from Consolas to Helvetica for a cleaner look ---
            "TLabel": {"configure": {"background": self.label_bg_color, "foreground": "#00C9FF", "font": ("Helvetica", 12)}},
            # Buttons with a vibrant color scheme
            # --- FONT CHANGE: Changed font from Consolas to Helvetica for a cleaner look ---
            "TButton": {"configure": {"background": "#33334D", "foreground": "#00C9FF", "font": ("Helvetica", 12, "bold"), "relief": "raised", "padding": 5}},
            "TButton:active": {"configure": {"background": "#00C9FF", "foreground": "#1A1A2E"}},
            # Progress bar for threat level
            "TProgressbar": {"configure": {"background": "#00FF00"}},
            # Notebook tabs (if used)
            "TNotebook": {"configure": {"background": "#0A192F"}},
            "TNotebook.Tab": {"configure": {"background": "#33334D", "foreground": "#FFFFFF"}},
            "TNotebook.Tab:selected": {"configure": {"background": "#1A1A2E"}},
        })
        self.style.theme_use("futuristic_theme")

    def create_widgets(self):
        """Builds all the GUI components."""
        # Main layout frame, now a standard tk.Frame for the fade effect
        self.main_frame = tk.Frame(self.master, bg=self.frame_bg_color, relief="solid", borderwidth=1, padx=15, pady=15)
        self.main_frame.pack(fill=tk.BOTH, expand=True)

        # Bottom Panel: Game Instructions (Moved to the top)
        self.instructions_frame = tk.Frame(self.main_frame, bg=self.frame_bg_color, relief="solid", borderwidth=1, padx=10, pady=10)
        self.instructions_frame.pack(fill=tk.X, pady=10)
        self.create_instructions_panel(self.instructions_frame)

        # Header with Score and Reset button
        self.header_frame = tk.Frame(self.main_frame, bg=self.frame_bg_color, relief="solid", borderwidth=1, padx=10, pady=10)
        self.header_frame.pack(fill=tk.X, pady=10)
        # --- FONT CHANGE: Changed font to Helvetica ---
        self.score_label = tk.Label(self.header_frame, text="SCORE: 0", font=("Helvetica", 16, "bold"), bg=self.label_bg_color, fg="#00FF00")
        self.score_label.pack(side=tk.LEFT)
        # --- FONT CHANGE: Changed font to Helvetica ---
        self.threat_label = tk.Label(self.header_frame, text="THREAT LEVEL: 0%", font=("Helvetica", 16, "bold"), bg=self.label_bg_color, fg="#FF0000")
        self.threat_label.pack(side=tk.LEFT, padx=50)
        
        # New timer label
        # --- FONT CHANGE: Changed font to Helvetica ---
        self.timer_label = tk.Label(self.header_frame, text="TIME: 15s", font=("Helvetica", 16, "bold"), bg=self.label_bg_color, fg="#00C9FF")
        self.timer_label.pack(side=tk.LEFT, padx=50)

        reset_button = ttk.Button(self.header_frame, text="RESET SYSTEM", command=self.reset_game, style="TButton")
        reset_button.pack(side=tk.RIGHT)

        # Content frames (left, middle, right)
        self.content_frame = tk.Frame(self.main_frame, bg=self.frame_bg_color, relief="solid", borderwidth=1, padx=10, pady=10)
        self.content_frame.pack(fill=tk.BOTH, expand=True)
        # Configure the grid to make columns and rows resize with the window
        self.content_frame.grid_columnconfigure(0, weight=1)
        self.content_frame.grid_columnconfigure(1, weight=2)
        self.content_frame.grid_columnconfigure(2, weight=1)
        self.content_frame.grid_rowconfigure(0, weight=1)

        # Left Panel: Metrics
        self.metrics_frame = tk.Frame(self.content_frame, bg=self.frame_bg_color, relief="solid", borderwidth=1, padx=10, pady=10)
        self.metrics_frame.grid(row=0, column=0, sticky="nsew", padx=10, pady=10)
        self.create_metrics_panel(self.metrics_frame)

        # Middle Panel: Incoming Packet
        self.packet_frame = tk.Frame(self.content_frame, bg=self.frame_bg_color, relief="solid", borderwidth=1, padx=10, pady=10)
        self.packet_frame.grid(row=0, column=1, sticky="nsew", padx=10, pady=10)
        self.create_packet_panel(self.packet_frame)

        # Right Panel: Firewall Rules
        self.rules_frame = tk.Frame(self.content_frame, bg=self.frame_bg_color, relief="solid", borderwidth=1, padx=10, pady=10)
        self.rules_frame.grid(row=0, column=2, sticky="nsew", padx=10, pady=10)
        self.create_rules_panel(self.rules_frame)

    def create_metrics_panel(self, parent):
        """Creates the Performance Metrics panel."""
        # --- FONT CHANGE: Changed font to Helvetica ---
        tk.Label(parent, text="Performance Metrics", font=("Helvetica", 14, "bold"), bg=self.label_bg_color, fg="#00C9FF").pack(pady=5)
        self.threats_blocked_label = tk.Label(parent, text="Threats Blocked: 0", bg=self.label_bg_color, fg="#FFFFFF")
        self.threats_blocked_label.pack(anchor="w", pady=2)
        self.legitimate_allowed_label = tk.Label(parent, text="Legitimate Allowed: 0", bg=self.label_bg_color, fg="#FFFFFF")
        self.legitimate_allowed_label.pack(anchor="w", pady=2)
        self.wrong_decisions_label = tk.Label(parent, text="Wrong Decisions: 0", bg=self.label_bg_color, fg="#FFFFFF")
        self.wrong_decisions_label.pack(anchor="w", pady=2)
        self.total_processed_label = tk.Label(parent, text="Total Processed: 0", bg=self.label_bg_color, fg="#FFFFFF")
        self.total_processed_label.pack(anchor="w", pady=2)
        self.accuracy_label = tk.Label(parent, text="Accuracy: 100.00%", bg=self.label_bg_color, fg="#FFFFFF")
        self.accuracy_label.pack(anchor="w", pady=2)

    def create_packet_panel(self, parent):
        """Creates the Incoming Packet panel."""
        # --- FONT CHANGE: Changed font to Helvetica ---
        tk.Label(parent, text="Incoming Packet", font=("Helvetica", 14, "bold"), bg=self.label_bg_color, fg="#00C9FF").pack(pady=5)
        
        self.packet_labels = {}
        fields = ["SRC IP", "DST IP", "PORT", "PROTOCOL", "TRAFFIC TYPE", "RISK LEVEL"]
        for field in fields:
            frame = tk.Frame(parent, bg=self.frame_bg_color)
            frame.pack(fill=tk.X, pady=2)
            tk.Label(frame, text=f"{field}:", width=15, bg=self.frame_bg_color, fg="#FFFFFF").pack(side=tk.LEFT)
            # The packet data itself will be a bright yellow/gold for visibility
            label = tk.Label(frame, text="N/A", fg="#FFD700", bg=self.frame_bg_color) 
            label.pack(side=tk.LEFT)
            self.packet_labels[field] = label

        # Decision buttons
        button_frame = tk.Frame(parent, bg=self.frame_bg_color)
        button_frame.pack(pady=20)
        ttk.Button(button_frame, text="ALLOW", style="TButton", command=lambda: self.make_decision('ALLOW')).pack(side=tk.LEFT, padx=10)
        ttk.Button(button_frame, text="BLOCK", style="TButton", command=lambda: self.make_decision('BLOCK')).pack(side=tk.LEFT, padx=10)

        # --- TEXT COLOR CHANGE: Changed result label color for better legibility ---
        self.result_label = tk.Label(parent, text="", font=("Helvetica", 12, "bold"), bg=self.label_bg_color, fg="#FFFF00")
        self.result_label.pack(pady=10)

    def create_rules_panel(self, parent):
        """Creates the Firewall Rules panel."""
        # --- FONT CHANGE: Changed font to Helvetica ---
        tk.Label(parent, text="Firewall Rules", font=("Helvetica", 14, "bold"), bg=self.label_bg_color, fg="#00C9FF").pack(pady=5)
        self.rules_frame = tk.Frame(parent, bg=self.frame_bg_color, relief="solid", borderwidth=1, padx=10, pady=10)
        self.rules_frame.pack(fill=tk.BOTH, expand=True)
        self.update_rules_display()

    def create_instructions_panel(self, parent):
        """Creates a panel with game instructions."""
        # --- FONT CHANGE: Changed font to Helvetica ---
        tk.Label(parent, text="How to Play", font=("Helvetica", 14, "bold"), bg=self.label_bg_color, fg="#00C9FF").pack(pady=5)
        instructions_text = (
            "Your goal is to be the system administrator and manage network traffic.\n\n"
            "1. An 'Incoming Packet' will appear with information about its port, protocol, and risk level.\n"
            "2. Your task is to decide whether to ALLOW or BLOCK the packet.\n"
            "3. Refer to the 'Firewall Rules' on the right. Rules are processed from top to bottom.\n"
            "   - If the packet matches a rule, you must follow the specified action (ALLOW or BLOCK).\n"
            "   - If no rule matches, the default policy is to BLOCK the packet.\n"
            "4. Correct decisions increase your score and reduce threat, while incorrect ones increase the 'Threat Level'.\n"
            "5. If the Threat Level reaches 100%, the system is compromised and the game is over.\n"
            "6. A time limit of 15 seconds is applied to each decision. Watch the timer!"
        )
        tk.Label(parent, text=instructions_text, justify=tk.LEFT, bg=self.label_bg_color, fg="#FFFFFF").pack(padx=10, pady=5, anchor="w")

    def update_rules_display(self):
        """Refreshes the display of firewall rules."""
        for widget in self.rules_frame.winfo_children():
            widget.destroy()
        for i, rule in enumerate(self.game.rules):
            rule_text = f"#{i+1}: {rule['action'].upper():<5} {rule['port']:<5} {rule['protocol']:<5} ({rule['name']})"
            tk.Label(self.rules_frame, text=rule_text, bg=self.frame_bg_color, fg="#FFFFFF").pack(anchor="w", pady=2)

    def update_gui(self):
        """Updates all display elements with current game state."""
        self.score_label.config(text=f"SCORE: {self.game.score}")
        self.threat_label.config(text=f"THREAT LEVEL: {self.game.threat_level}%")
        
        self.threats_blocked_label.config(text=f"Threats Blocked: {self.game.threats_blocked}")
        self.legitimate_allowed_label.config(text=f"Legitimate Allowed: {self.game.legitimate_allowed}")
        self.wrong_decisions_label.config(text=f"Wrong Decisions: {self.game.wrong_decisions}")
        self.total_processed_label.config(text=f"Total Processed: {self.game.total_processed}")
        accuracy = (self.game.total_processed - self.game.wrong_decisions) / self.game.total_processed * 100 if self.game.total_processed > 0 else 100
        self.accuracy_label.config(text=f"Accuracy: {accuracy:.2f}%")

        if self.game.current_packet:
            self.packet_labels["SRC IP"].config(text=self.game.current_packet['src_ip'])
            self.packet_labels["DST IP"].config(text=self.game.current_packet['dst_ip'])
            self.packet_labels["PORT"].config(text=self.game.current_packet['port'])
            self.packet_labels["PROTOCOL"].config(text=self.game.current_packet['protocol'])
            self.packet_labels["TRAFFIC TYPE"].config(text=self.game.current_packet['type'])
            self.packet_labels["RISK LEVEL"].config(text=self.game.current_packet['risk'])

    def process_next_packet(self):
        """Generates a new packet and updates the GUI."""
        # Cancel any existing timer before starting a new one
        if hasattr(self, 'timer_id'):
            self.master.after_cancel(self.timer_id)
        
        # Check for game over condition
        if self.game.threat_level >= 100:
            messagebox.showinfo("Game Over", f"SYSTEM COMPROMISED! Final Score: {self.game.score}")
            self.game.reset_system()
            self.update_gui()
            
        # Change rules every 5 packets
        if self.game.total_processed % 5 == 0 and self.game.total_processed > 0:
            random.shuffle(self.game.rules)
            self.update_rules_display()
            
        self.game.current_packet = generate_packet()
        self.update_gui()
        
        # Start the timer for the new packet
        self.time_left = 15
        self.countdown()

    def countdown(self):
        """Handles the countdown timer for each packet."""
        self.timer_label.config(text=f"TIME: {self.time_left}s")
        if self.time_left > 0:
            self.time_left -= 1
            self.timer_id = self.master.after(1000, self.countdown)
        else:
            # Time's up! Treat as a wrong decision
            result_message = self.game.update_metrics('TIMEOUT')
            self.result_label.config(text="⏰ Time's Up! Decision defaulted to incorrect.")
            
            self.update_gui()
            
            # Wait a moment before processing the next packet
            self.master.after(1000, self.process_next_packet)

    def fade_background(self, target_color, duration_ms):
        """
        Smoothly fades the background of a widget from its current color to the target color,
        then fades back to the original dark blue.
        """
        steps = 50  # Number of steps in the animation
        step_delay = duration_ms // steps
        
        # Store original colors
        original_colors = {widget: widget.cget('bg') for widget in self.flashable_widgets}
        
        start_rgb = hex_to_rgb(self.frame_bg_color)
        target_rgb = hex_to_rgb(target_color)
        
        def fade_step(current_step):
            if current_step >= steps:
                # Fade back to the original color
                self.master.after(step_delay, lambda: fade_back(steps, steps))
                return
            
            # Interpolate from original to target color
            current_rgb = interpolate_rgb(start_rgb, target_rgb, current_step, steps)
            new_color_hex = rgb_to_hex(current_rgb)
            
            for widget in self.flashable_widgets:
                widget.config(bg=new_color_hex)
            
            self.master.after(step_delay, lambda: fade_step(current_step + 1))
        
        def fade_back(current_step, total_steps):
            if current_step <= 0:
                # Animation is complete, reset to original colors
                for widget, color in original_colors.items():
                    widget.config(bg=color)
                return

            # Interpolate from target back to original color
            current_rgb = interpolate_rgb(target_rgb, start_rgb, total_steps - current_step, total_steps)
            new_color_hex = rgb_to_hex(current_rgb)

            for widget in self.flashable_widgets:
                widget.config(bg=new_color_hex)

            self.master.after(step_delay, lambda: fade_back(current_step - 1, total_steps))

        fade_step(0)

    def make_decision(self, decision):
        """Handles player's decision and updates game state."""
        # Cancel the timer when a decision is made
        if hasattr(self, 'timer_id'):
            self.master.after_cancel(self.timer_id)
        
        if self.game.current_packet:
            correct_action = self.game.get_correct_action()
            
            if decision == correct_action:
                self.fade_background("#00FF00", 500) # Fade green for 0.5s
            else:
                self.fade_background("#FF0000", 500) # Fade red for 0.5s
            
            result_message = self.game.update_metrics(decision)
            self.result_label.config(text=result_message)
            self.update_gui()
            
            # Wait a moment before processing the next packet
            self.master.after(1000, self.process_next_packet)

    def reset_game(self):
        """Resets the game state and UI."""
        # Cancel the timer if the user resets the game
        if hasattr(self, 'timer_id'):
            self.master.after_cancel(self.timer_id)
            
        self.game.reset_system()
        self.update_gui()
        self.process_next_packet()

# Main application loop
if __name__ == "__main__":
    root = tk.Tk()
    app = FirewallFrenzyGUI(root)
    root.mainloop()
