import customtkinter as ctk
import tkinter as tk
from tkinter import messagebox, filedialog
import pyperclip
import json
import csv
from datetime import datetime
from backend import (
    PasswordStrengthAnalyzer, PasswordGenerator, PasswordHasher,
    FormValidator, SecurityLogger, get_available_kdf_methods, 
    generate_and_hash_passwords
)

# Configure CustomTkinter
ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")


class PasswordStrengthTab:
    """Password strength checker tab"""
    
    STRENGTH_COLORS = {
        'Empty': '#666666',
        'Very Weak': '#FF1744',
        'Weak': '#FF5722',
        'Moderate': '#FF9800',
        'Strong': '#4CAF50',
        'Very Strong': '#00E676'
    }
    
    REQUIREMENTS_CONFIG = [
        ("length", "At least 8 characters"),
        ("uppercase", "Uppercase letters (A-Z)"),
        ("lowercase", "Lowercase letters (a-z)"),
        ("digits", "Numbers (0-9)"),
        ("special", "Special characters (!@#$%^&*())")
    ]
    
    def __init__(self, parent):
        self.frame = ctk.CTkFrame(parent, fg_color="transparent")
        self.analyzer = PasswordStrengthAnalyzer()
        self.requirement_labels = {}
        self.setup_ui()
    
    def setup_ui(self):
        self._create_header()
        self._create_input_section()
        self._create_results_section()
    
    def _create_header(self):
        """Create header section"""
        title = ctk.CTkLabel(
            self.frame,
            text="Password Strength Analyzer",
            font=("Arial", 24, "bold")
        )
        title.pack(pady=(20, 30))
    
    def _create_input_section(self):
        """Create password input section"""
        input_frame = ctk.CTkFrame(self.frame)
        input_frame.pack(fill="x", padx=40, pady=(0, 20))
        
        ctk.CTkLabel(
            input_frame,
            text="Enter Password:",
            font=("Arial", 16, "bold")
        ).pack(anchor="w", padx=20, pady=(20, 5))
        
        self.password_entry = ctk.CTkEntry(
            input_frame,
            placeholder_text="Type your password here...",
            height=40,
            font=("Arial", 14),
            show="*"
        )
        self.password_entry.pack(fill="x", padx=20, pady=(0, 10))
        self.password_entry.bind("<KeyRelease>", self.on_password_change)
        
        self.show_password_var = ctk.BooleanVar()
        show_checkbox = ctk.CTkCheckBox(
            input_frame,
            text="Show Password",
            variable=self.show_password_var,
            command=self.toggle_password_visibility
        )
        show_checkbox.pack(anchor="w", padx=20, pady=(0, 20))
    
    def _create_results_section(self):
        """Create results display section"""
        results_frame = ctk.CTkFrame(self.frame)
        results_frame.pack(fill="both", expand=True, padx=40, pady=(0, 20))
        
        self.strength_label = ctk.CTkLabel(
            results_frame,
            text="Password Strength: Not Analyzed",
            font=("Arial", 18, "bold")
        )
        self.strength_label.pack(pady=(20, 10))
        
        self.strength_bar = ctk.CTkProgressBar(
            results_frame,
            width=300,
            height=20
        )
        self.strength_bar.pack(pady=(0, 20))
        self.strength_bar.set(0)
        
        self._create_requirements_checklist(results_frame)
        self._create_feedback_section(results_frame)
    
    def _create_requirements_checklist(self, parent):
        """Create requirements checklist"""
        requirements_frame = ctk.CTkFrame(parent, fg_color="transparent")
        requirements_frame.pack(fill="x", padx=20, pady=(0, 10))
        
        ctk.CTkLabel(
            requirements_frame,
            text="Password Requirements:",
            font=("Arial", 14, "bold")
        ).pack(anchor="w", pady=(0, 10))
        
        for req_id, req_text in self.REQUIREMENTS_CONFIG:
            label = ctk.CTkLabel(
                requirements_frame,
                text=f"X {req_text}",
                font=("Arial", 12),
                text_color="#FF5555"
            )
            label.pack(anchor="w", padx=20, pady=2)
            self.requirement_labels[req_id] = label
    
    def _create_feedback_section(self, parent):
        """Create feedback text section"""
        self.feedback_text = ctk.CTkTextbox(
            parent,
            height=100,
            font=("Arial", 12)
        )
        self.feedback_text.pack(fill="x", padx=20, pady=(10, 20))
    
    def toggle_password_visibility(self):
        """Toggle password visibility"""
        self.password_entry.configure(show="" if self.show_password_var.get() else "*")
    
    def on_password_change(self, event=None):
        """Handle password change event"""
        password = self.password_entry.get()
        result = self.analyzer.analyze_strength(password)
        self.update_display(result)
    
    def update_display(self, result):
        """Update display with analysis results"""
        strength = result['strength']
        
        self.strength_label.configure(
            text=f"Password Strength: {strength}",
            text_color=self.STRENGTH_COLORS.get(strength, '#666666')
        )
        
        self.strength_bar.set(result['score'] / 100)
        self._update_requirements_display(result['requirements'])
        self._update_feedback_display(result['feedback'])
    
    def _update_requirements_display(self, requirements):
        """Update requirements checklist display"""
        for req_id, label in self.requirement_labels.items():
            current_text = label.cget("text")
            if requirements.get(req_id, False):
                new_text = current_text.replace("X", "✓")
                color = "#4CAF50"
            else:
                new_text = current_text.replace("✓", "X")
                color = "#FF5555"
            
            label.configure(text=new_text, text_color=color)
    
    def _update_feedback_display(self, feedback):
        """Update feedback text display"""
        self.feedback_text.delete("1.0", "end")
        feedback_text = "Suggestions for improvement:\n\n" + "\n".join(f"• {tip}" for tip in feedback)
        self.feedback_text.insert("1.0", feedback_text)


class PasswordGeneratorTab:
    """Password generator and hasher tab with enhanced features"""
    
    def __init__(self, parent):
        self.frame = ctk.CTkFrame(parent, fg_color="transparent")
        self.generator = PasswordGenerator()
        self.hasher = PasswordHasher()
        self.logger = SecurityLogger()
        self.kdf_methods = get_available_kdf_methods()
        self.generated_passwords = []
        self.hash_results = []
        self.setup_ui()
    
    def setup_ui(self):
        title = ctk.CTkLabel(
            self.frame,
            text="Password Generator & Hasher",
            font=("Arial", 24, "bold")
        )
        title.pack(pady=(20, 10))
        
        # Info line
        info_label = ctk.CTkLabel(
            self.frame,
            text="💡 All passwords are hashed immediately upon generation using your selected KDF and iteration count",
            font=("Arial", 11),
            text_color="#888888"
        )
        info_label.pack(pady=5)
        
        main_container = ctk.CTkFrame(self.frame, fg_color="transparent")
        main_container.pack(fill="both", expand=True, padx=20, pady=10)
        
        # Left: generation options
        left_frame = ctk.CTkFrame(main_container)
        left_frame.pack(side="left", fill="both", expand=True, padx=(0, 10))
        self._setup_generation_options(left_frame)
        
        # Right: results
        right_frame = ctk.CTkFrame(main_container)
        right_frame.pack(side="right", fill="both", expand=True, padx=(10, 0))
        self._setup_results_section(right_frame)
    
    def _setup_generation_options(self, parent):
        """Setup password generation options"""
        ctk.CTkLabel(
            parent,
            text="Generation Options",
            font=("Arial", 18, "bold")
        ).pack(pady=(20, 15))
        
        # Password count input
        count_frame = ctk.CTkFrame(parent, fg_color="transparent")
        count_frame.pack(fill="x", padx=20, pady=(0, 10))
        
        ctk.CTkLabel(count_frame, text="Number of Passwords:", font=("Arial", 12, "bold")).pack(side="left", padx=(0, 10))
        self.count_var = tk.StringVar(value="5")
        self.count_spinbox = ctk.CTkEntry(count_frame, textvariable=self.count_var, width=80, font=("Arial", 12))
        self.count_spinbox.pack(side="left", padx=5)
        ctk.CTkLabel(count_frame, text="(1-50)", font=("Arial", 10), text_color="gray").pack(side="left")
        
        # Length setting
        length_frame = ctk.CTkFrame(parent, fg_color="transparent")
        length_frame.pack(fill="x", padx=20, pady=(0, 10))
        
        ctk.CTkLabel(length_frame, text="Password Length:", font=("Arial", 12, "bold")).pack(side="left", padx=(0, 10))
        self.length_var = tk.StringVar(value="12")
        ctk.CTkEntry(length_frame, textvariable=self.length_var, width=80, font=("Arial", 12)).pack(side="left")
        
        # Character options
        options_frame = ctk.CTkFrame(parent, fg_color="transparent")
        options_frame.pack(fill="x", padx=20, pady=(10, 0))
        
        ctk.CTkLabel(options_frame, text="Include Characters:", font=("Arial", 12, "bold")).pack(anchor="w", pady=(0, 5))
        
        self.uppercase_var = ctk.BooleanVar(value=True)
        self.lowercase_var = ctk.BooleanVar(value=True)
        self.digits_var = ctk.BooleanVar(value=True)
        self.special_var = ctk.BooleanVar(value=True)
        self.exclude_ambiguous_var = ctk.BooleanVar(value=False)
        
        for var, text in [
            (self.uppercase_var, "Uppercase (A-Z)"),
            (self.lowercase_var, "Lowercase (a-z)"),
            (self.digits_var, "Digits (0-9)"),
            (self.special_var, "Special (!@#$%^&*)"),
            (self.exclude_ambiguous_var, "Exclude ambiguous (0,O,l,1)")
        ]:
            ctk.CTkCheckBox(options_frame, text=text, variable=var, font=("Arial", 11)).pack(anchor="w", pady=2)
        
        ctk.CTkButton(
            parent,
            text="Generate Passwords",
            command=self.generate_passwords,
            height=40,
            font=("Arial", 14, "bold")
        ).pack(fill="x", padx=20, pady=(15, 10))
        
        # Hash Options Section
        ctk.CTkLabel(
            parent,
            text="Hash Options",
            font=("Arial", 18, "bold")
        ).pack(pady=(20, 10))
        
        # KDF Method selection
        kdf_frame = ctk.CTkFrame(parent, fg_color="transparent")
        kdf_frame.pack(fill="x", padx=20, pady=(0, 5))
        
        ctk.CTkLabel(kdf_frame, text="KDF Method:", font=("Arial", 12, "bold")).pack(side="left", padx=(0, 10))
        self.kdf_var = tk.StringVar(value="pbkdf2")
        kdf_dropdown = ctk.CTkOptionMenu(
            kdf_frame,
            variable=self.kdf_var,
            values=list(self.kdf_methods.keys()),
            width=200,
            font=("Arial", 12)
        )
        kdf_dropdown.pack(side="left")
        
        # KDF info
        kdf_info = ctk.CTkLabel(
            parent,
            text="ℹ️ PBKDF2 recommended (NIST 2023)",
            font=("Arial", 10),
            text_color="#888888"
        )
        kdf_info.pack(padx=20, pady=(2, 10))
        
        # PBKDF2 Iterations
        iter_frame = ctk.CTkFrame(parent, fg_color="transparent")
        iter_frame.pack(fill="x", padx=20, pady=(0, 5))
        
        ctk.CTkLabel(iter_frame, text="PBKDF2 Iterations:", font=("Arial", 12, "bold")).pack(side="left", padx=(0, 10))
        self.iterations_var = tk.StringVar(value="310000")
        self.iterations_entry = ctk.CTkEntry(iter_frame, textvariable=self.iterations_var, width=120, font=("Arial", 12))
        self.iterations_entry.pack(side="left")
        
        # Warning label for low iterations
        self.iteration_warning = ctk.CTkLabel(
            parent,
            text="",
            text_color="orange",
            font=("Arial", 11)
        )
        self.iteration_warning.pack(padx=20, pady=(2, 0))
        self.iterations_var.trace_add("write", lambda *_: self.check_iterations())
        self.check_iterations()
    
    def _setup_results_section(self, parent):
        """Setup results display section"""
        # Summary label
        self.summary_label = ctk.CTkLabel(
            parent,
            text="No passwords generated yet",
            font=("Arial", 14),
            text_color="gray"
        )
        self.summary_label.pack(pady=(20, 10))
        
        # Results display using Textbox (since we don't have Treeview in original MS1)
        results_label = ctk.CTkLabel(
            parent,
            text="Generated Passwords & Hashes",
            font=("Arial", 18, "bold")
        )
        results_label.pack(pady=(10, 5))
        
        self.results_text = ctk.CTkTextbox(
            parent,
            height=400,
            font=("Courier", 10)
        )
        self.results_text.pack(fill="both", expand=True, padx=20, pady=(0, 10))
        
        # Action buttons
        btn_frame = ctk.CTkFrame(parent, fg_color="transparent")
        btn_frame.pack(fill="x", padx=20, pady=(0, 20))
        
        ctk.CTkButton(
            btn_frame,
            text="Copy All",
            command=self.copy_all,
            width=90,
            height=32,
            font=("Arial", 11)
        ).pack(side="left", padx=5)
        
        ctk.CTkButton(
            btn_frame,
            text="Export CSV",
            command=self.export_csv,
            width=90,
            height=32,
            font=("Arial", 11)
        ).pack(side="left", padx=5)
        
        ctk.CTkButton(
            btn_frame,
            text="Export JSON",
            command=self.export_json,
            width=90,
            height=32,
            font=("Arial", 11)
        ).pack(side="left", padx=5)
        
        ctk.CTkButton(
            btn_frame,
            text="Clear",
            command=self.clear_all,
            width=70,
            height=32,
            font=("Arial", 11)
        ).pack(side="right", padx=5)
    
    def check_iterations(self):
        """Check and warn if iterations are below recommended threshold"""
        try:
            iterations = int(self.iterations_var.get())
            if iterations < 310000:
                self.iteration_warning.configure(
                    text="⚠️ Warning: Below recommended 310,000!"
                )
            else:
                self.iteration_warning.configure(
                    text="✓ Meets NIST 2023 guidance",
                    text_color="green"
                )
        except ValueError:
            self.iteration_warning.configure(
                text="⚠️ Invalid number",
                text_color="orange"
            )
    
    def generate_passwords(self):
        """Generate multiple passwords and hash them"""
        try:
            # Get password count
            count = int(self.count_var.get())
            if count < 1 or count > 50:
                messagebox.showerror("Error", "Password count must be between 1 and 50")
                return
            
            # Generate and hash passwords
            length = int(self.length_var.get())
            kdf_method = self.kdf_var.get()
            iterations = int(self.iterations_var.get()) if kdf_method == 'pbkdf2' else None
            
            # Use backend function to generate and hash
            result = generate_and_hash_passwords(
                count=count,
                length=length,
                method=kdf_method,
                iterations=iterations,
                include_uppercase=self.uppercase_var.get(),
                include_lowercase=self.lowercase_var.get(),
                include_digits=self.digits_var.get(),
                include_special=self.special_var.get(),
                exclude_ambiguous=self.exclude_ambiguous_var.get()
            )
            
            self.hash_results = result['results']
            
            # Update summary
            self.summary_label.configure(
                text=f"✅ {count} passwords generated and hashed successfully.",
                text_color="green"
            )
            
            # Display results
            self.results_text.delete("1.0", "end")
            
            output_lines = []
            output_lines.append("=" * 80)
            output_lines.append(f"GENERATED PASSWORDS & HASHES ({count} total)")
            output_lines.append("=" * 80)
            output_lines.append("")
            
            for i, res in enumerate(self.hash_results, 1):
                output_lines.append(f"Password {i}:")
                output_lines.append(f"  Password:   {res['password']}")
                output_lines.append(f"  KDF:        {res['kdf']}")
                
                if 'salt' in res:
                    output_lines.append(f"  Salt:       {res['salt'][:32]}..." if len(res['salt']) > 32 else f"  Salt:       {res['salt']}")
                
                if 'iterations' in res:
                    output_lines.append(f"  Iterations: {res['iterations']}")
                
                hash_display = res['hash'][:64] + "..." if len(res['hash']) > 64 else res['hash']
                output_lines.append(f"  Hash:       {hash_display}")
                output_lines.append("")
            
            self.results_text.insert("1.0", "\n".join(output_lines))
            
            # Show warning if iterations below threshold
            if kdf_method == 'pbkdf2' and iterations < 310000:
                messagebox.showwarning(
                    "Low Iterations",
                    f"⚠️ You used {iterations} iterations, which is below the recommended 310,000 (NIST 2023)"
                )
        
        except Exception as e:
            messagebox.showerror("Error", f"Generation error: {str(e)}")
    
    def copy_all(self):
        """Copy all results to clipboard"""
        if not self.hash_results:
            messagebox.showinfo("Info", "No results to copy")
            return
        
        content = self.results_text.get("1.0", "end-1c")
        pyperclip.copy(content)
        messagebox.showinfo("Success", "Results copied to clipboard")
    
    def export_csv(self):
        """Export results to CSV"""
        if not self.hash_results:
            messagebox.showinfo("Info", "No results to export")
            return
        
        filename = filedialog.asksaveasfilename(
            defaultextension=".csv",
            filetypes=[("CSV files", "*.csv")]
        )
        
        if filename:
            try:
                with open(filename, 'w', newline='', encoding='utf-8') as f:
                    writer = csv.writer(f)
                    writer.writerow(['#', 'Password', 'Salt', 'KDF', 'Iterations', 'Hash'])
                    
                    for i, res in enumerate(self.hash_results, 1):
                        writer.writerow([
                            i,
                            res['password'],
                            res.get('salt', 'N/A'),
                            res['kdf'],
                            res.get('iterations', 'N/A'),
                            res['hash']
                        ])
                
                messagebox.showinfo("Success", f"Exported to {filename}")
            except Exception as e:
                messagebox.showerror("Error", f"Export failed: {str(e)}")
    
    def export_json(self):
        """Export results to JSON"""
        if not self.hash_results:
            messagebox.showinfo("Info", "No results to export")
            return
        
        filename = filedialog.asksaveasfilename(
            defaultextension=".json",
            filetypes=[("JSON files", "*.json")]
        )
        
        if filename:
            try:
                with open(filename, 'w', encoding='utf-8') as f:
                    json.dump({
                        'generated_at': datetime.now().isoformat(),
                        'count': len(self.hash_results),
                        'results': self.hash_results
                    }, f, indent=2)
                
                messagebox.showinfo("Success", f"Exported to {filename}")
            except Exception as e:
                messagebox.showerror("Error", f"Export failed: {str(e)}")
    
    def clear_all(self):
        """Clear all results"""
        self.results_text.delete("1.0", "end")
        self.hash_results = []
        self.summary_label.configure(
            text="No passwords generated yet",
            text_color="gray"
        )


class FormValidatorTab:
    """Form validation and sanitization tab"""
    
    def __init__(self, parent):
        self.frame = ctk.CTkFrame(parent, fg_color="transparent")
        self.validator = FormValidator()
        self.logger = SecurityLogger()
        self.setup_ui()
    
    def setup_ui(self):
        title = ctk.CTkLabel(
            self.frame,
            text="Form Validator & XSS Sanitizer",
            font=("Arial", 24, "bold")
        )
        title.pack(pady=(20, 30))
        
        main_container = ctk.CTkFrame(self.frame, fg_color="transparent")
        main_container.pack(fill="both", expand=True, padx=20)
        
        input_frame = ctk.CTkFrame(main_container)
        input_frame.pack(side="left", fill="both", expand=True, padx=(0, 10))
        self._setup_input_form(input_frame)
        
        results_frame = ctk.CTkFrame(main_container)
        results_frame.pack(side="right", fill="both", expand=True, padx=(10, 0))
        self._setup_results_display(results_frame)
    
    def _setup_input_form(self, parent):
        """Setup input form section"""
        ctk.CTkLabel(
            parent,
            text="Test Form",
            font=("Arial", 18, "bold")
        ).pack(pady=(20, 20))
        
        self._create_input_fields(parent)
        self._create_form_buttons(parent)
    
    def _create_input_fields(self, parent):
        """Create form input fields"""
        self._create_input_field(parent, "Username *", "username_entry", "johndoe123")
        self._create_input_field(parent, "Email *", "email_entry", "user@example.com")
        self._create_input_field(parent, "Age", "age_entry", "25")
        
        ctk.CTkLabel(
            parent,
            text="Message:",
            font=("Arial", 12, "bold")
        ).pack(anchor="w", padx=20, pady=(15, 5))
        
        self.message_text = ctk.CTkTextbox(
            parent,
            height=100,
            font=("Arial", 12)
        )
        self.message_text.pack(fill="x", padx=20, pady=(0, 15))
    
    def _create_input_field(self, parent, label_text, attr_name, placeholder):
        """Create a labeled input field"""
        ctk.CTkLabel(
            parent,
            text=label_text,
            font=("Arial", 12, "bold")
        ).pack(anchor="w", padx=20, pady=(15, 5))
        
        entry = ctk.CTkEntry(
            parent,
            placeholder_text=placeholder,
            height=35,
            font=("Arial", 12)
        )
        entry.pack(fill="x", padx=20, pady=(0, 5))
        setattr(self, attr_name, entry)
    
    def _create_form_buttons(self, parent):
        """Create form control buttons"""
        button_frame = ctk.CTkFrame(parent, fg_color="transparent")
        button_frame.pack(fill="x", padx=20, pady=(0, 20))
        
        ctk.CTkButton(
            button_frame,
            text="Validate Form",
            command=self.validate_form,
            height=40,
            font=("Arial", 14, "bold")
        ).pack(fill="x", pady=(0, 10))
        
        ctk.CTkButton(
            button_frame,
            text="Load XSS Test Data",
            command=self.load_test_data,
            height=35,
            font=("Arial", 12),
            fg_color="#FF5722",
            hover_color="#E64A19"
        ).pack(fill="x", pady=(0, 10))
        
        ctk.CTkButton(
            button_frame,
            text="Clear Form",
            command=self.clear_form,
            height=35,
            font=("Arial", 12)
        ).pack(fill="x")
    
    def _setup_results_display(self, parent):
        """Setup results display section"""
        ctk.CTkLabel(
            parent,
            text="Validation Results",
            font=("Arial", 18, "bold")
        ).pack(pady=(20, 15))
        
        # Status chip at the top
        self.status_chip = ctk.CTkFrame(parent, fg_color="#2b2b2b", corner_radius=20, height=40)
        self.status_chip.pack(pady=(0, 15))
        
        self.status_label = ctk.CTkLabel(
            self.status_chip,
            text="Not Validated",
            font=("Arial", 13, "bold"),
            text_color="#888888"
        )
        self.status_label.pack(padx=20, pady=10)
        
        # Scrollable results container
        self.results_container = ctk.CTkScrollableFrame(
            parent,
            fg_color="transparent",
            height=400
        )
        self.results_container.pack(fill="both", expand=True, padx=20, pady=(0, 20))
        
        # Initial empty state
        self.empty_state_label = ctk.CTkLabel(
            self.results_container,
            text="👆 Fill out the form and click 'Validate Form' to see results",
            font=("Arial", 12),
            text_color="#666666"
        )
        self.empty_state_label.pack(pady=50)
    
    def validate_form(self):
        """Validate the form data"""
        form_data = self._get_form_data()
        result = self.validator.validate_form(**form_data)
        
        self._update_status_display(result['is_valid'])
        self._display_validation_results(result)
    
    def _get_form_data(self):
        """Get current form data"""
        return {
            'username': self.username_entry.get(),
            'email': self.email_entry.get(),
            'age': self.age_entry.get(),
            'message': self.message_text.get("1.0", "end-1c")
        }
    
    def _update_status_display(self, is_valid):
        """Update validation status chip"""
        if is_valid:
            self.status_chip.configure(fg_color="#1a5d1a")
            self.status_label.configure(
                text="✓ Validation Successful",
                text_color="#4CAF50"
            )
        else:
            self.status_chip.configure(fg_color="#5d1a1a")
            self.status_label.configure(
                text="✗ Validation Failed",
                text_color="#F44336"
            )
    
    def _display_validation_results(self, result):
        """Display validation results with polished UI components"""
        # Clear previous results
        for widget in self.results_container.winfo_children():
            widget.destroy()
        
        # Display errors if any
        if result['errors']:
            self._create_errors_section(result['errors'])
        
        # Display warnings if any
        if result['warnings']:
            self._create_warnings_section(result['warnings'])
        
        # Display sanitized data if valid
        if result['is_valid']:
            self._create_data_section(result['data'])
        
        # If no errors and no data, show empty state
        if not result['errors'] and not result['warnings'] and not result['is_valid']:
            empty_label = ctk.CTkLabel(
                self.results_container,
                text="No results to display",
                font=("Arial", 12),
                text_color="#666666"
            )
            empty_label.pack(pady=50)
    
    def _create_errors_section(self, errors):
        """Create polished errors section"""
        # Section header
        error_header = ctk.CTkFrame(self.results_container, fg_color="#5d1a1a", corner_radius=10)
        error_header.pack(fill="x", pady=(0, 10))
        
        header_label = ctk.CTkLabel(
            error_header,
            text="🚨 Validation Errors",
            font=("Arial", 14, "bold"),
            text_color="#F44336"
        )
        header_label.pack(anchor="w", padx=15, pady=10)
        
        # Error cards
        for error in errors:
            error_card = ctk.CTkFrame(self.results_container, fg_color="#2b2b2b", corner_radius=8)
            error_card.pack(fill="x", pady=5)
            
            error_content = ctk.CTkFrame(error_card, fg_color="transparent")
            error_content.pack(fill="x", padx=15, pady=12)
            
            # Error icon
            icon_label = ctk.CTkLabel(
                error_content,
                text="•",
                font=("Arial", 20, "bold"),
                text_color="#F44336",
                width=20
            )
            icon_label.pack(side="left", padx=(0, 10))
            
            # Error message
            msg_label = ctk.CTkLabel(
                error_content,
                text=error,
                font=("Arial", 12),
                text_color="#FFFFFF",
                anchor="w",
                justify="left",
                wraplength=400
            )
            msg_label.pack(side="left", fill="x", expand=True)
    
    def _create_warnings_section(self, warnings):
        """Create polished warnings section"""
        # Section header
        warning_header = ctk.CTkFrame(self.results_container, fg_color="#5d4a1a", corner_radius=10)
        warning_header.pack(fill="x", pady=(10, 10))
        
        header_label = ctk.CTkLabel(
            warning_header,
            text="⚠️ Security Warnings",
            font=("Arial", 14, "bold"),
            text_color="#FFA726"
        )
        header_label.pack(anchor="w", padx=15, pady=10)
        
        # Warning cards
        for warning in warnings:
            warning_card = ctk.CTkFrame(self.results_container, fg_color="#2b2b2b", corner_radius=8)
            warning_card.pack(fill="x", pady=5)
            
            warning_content = ctk.CTkFrame(warning_card, fg_color="transparent")
            warning_content.pack(fill="x", padx=15, pady=12)
            
            # Warning icon
            icon_label = ctk.CTkLabel(
                warning_content,
                text="⚠",
                font=("Arial", 16, "bold"),
                text_color="#FFA726",
                width=20
            )
            icon_label.pack(side="left", padx=(0, 10))
            
            # Warning message
            msg_label = ctk.CTkLabel(
                warning_content,
                text=warning,
                font=("Arial", 12),
                text_color="#FFFFFF",
                anchor="w",
                justify="left",
                wraplength=400
            )
            msg_label.pack(side="left", fill="x", expand=True)
    
    def _create_data_section(self, data):
        """Create polished sanitized data section"""
        # Section header
        data_header = ctk.CTkFrame(self.results_container, fg_color="#1a5d1a", corner_radius=10)
        data_header.pack(fill="x", pady=(10, 10))
        
        header_label = ctk.CTkLabel(
            data_header,
            text="✅ Sanitized Data",
            font=("Arial", 14, "bold"),
            text_color="#4CAF50"
        )
        header_label.pack(anchor="w", padx=15, pady=10)
        
        # Data cards
        data_items = [
            ("Username", data.get('username', 'N/A'), "👤"),
            ("Email", data.get('email', 'N/A'), "✉️"),
            ("Age", str(data.get('age', 'Not provided')), "🎂"),
        ]
        
        for label, value, icon in data_items:
            self._create_data_item(label, value, icon)
        
        # Message (if present and not too long)
        message = data.get('message')
        if message:
            message_display = message if len(message) <= 100 else message[:100] + "..."
            self._create_data_item("Message", message_display, "💬")
    
    def _create_data_item(self, label, value, icon):
        """Create a single data item card"""
        item_card = ctk.CTkFrame(self.results_container, fg_color="#2b2b2b", corner_radius=8)
        item_card.pack(fill="x", pady=5)
        
        item_content = ctk.CTkFrame(item_card, fg_color="transparent")
        item_content.pack(fill="x", padx=15, pady=12)
        
        # Icon
        icon_label = ctk.CTkLabel(
            item_content,
            text=icon,
            font=("Arial", 16),
            width=30
        )
        icon_label.pack(side="left", padx=(0, 10))
        
        # Label and value container
        text_container = ctk.CTkFrame(item_content, fg_color="transparent")
        text_container.pack(side="left", fill="x", expand=True)
        
        # Label
        label_widget = ctk.CTkLabel(
            text_container,
            text=label + ":",
            font=("Arial", 11, "bold"),
            text_color="#888888",
            anchor="w"
        )
        label_widget.pack(anchor="w")
        
        # Value
        value_widget = ctk.CTkLabel(
            text_container,
            text=value,
            font=("Arial", 12),
            text_color="#FFFFFF",
            anchor="w",
            wraplength=400
        )
        value_widget.pack(anchor="w")
    
    def load_test_data(self):
        """Load test data with XSS attempts"""
        self.clear_form()
        
        test_data = {
            'username': "John <script>alert('XSS')</script> Doe",
            'email': "test@example.com",
            'age': "25",
            'message': (
                "Hello! <b>Bold text</b> and <script>alert('Malicious!')</script> "
                "Also trying <img src=x onerror=alert('XSS')> and "
                "<a href='javascript:alert(\"XSS\")'>Click me</a> attacks."
            )
        }
        
        self.username_entry.insert(0, test_data['username'])
        self.email_entry.insert(0, test_data['email'])
        self.age_entry.insert(0, test_data['age'])
        self.message_text.insert("1.0", test_data['message'])
    
    def clear_form(self):
        """Clear all form fields and reset results"""
        self.username_entry.delete(0, "end")
        self.email_entry.delete(0, "end")
        self.age_entry.delete(0, "end")
        self.message_text.delete("1.0", "end")
        
        # Reset status chip
        self.status_chip.configure(fg_color="#2b2b2b")
        self.status_label.configure(
            text="Not Validated",
            text_color="#888888"
        )
        
        # Clear results and show empty state
        for widget in self.results_container.winfo_children():
            widget.destroy()
        
        self.empty_state_label = ctk.CTkLabel(
            self.results_container,
            text="👆 Fill out the form and click 'Validate Form' to see results",
            font=("Arial", 12),
            text_color="#666666"
        )
        self.empty_state_label.pack(pady=50)


class WebSecurityTool:
    """Main application class"""
    
    def __init__(self):
        self.root = ctk.CTk()
        self.root.title("Professional Web Security Tool Suite")
        self.root.geometry("1000x950")
        self.root.minsize(1000, 700)
        self.setup_ui()
    
    def setup_ui(self):
        self._create_header()
        self._create_tabview()
        self._create_status_bar()
    
    def _create_header(self):
        """Create application header"""
        main_title = ctk.CTkLabel(
            self.root,
            text="Web Security Tool Suite",
            font=("Arial", 28, "bold")
        )
        main_title.pack(pady=(20, 10))
        
        subtitle = ctk.CTkLabel(
            self.root,
            text="Password Analysis • Generation • Hashing • Form Validation • XSS Protection",
            font=("Arial", 14),
            text_color="#888888"
        )
        subtitle.pack(pady=(0, 30))
    
    def _create_tabview(self):
        """Create main tabview with all tabs"""
        self.tabview = ctk.CTkTabview(self.root, width=1100, height=650)
        self.tabview.pack(expand=True, fill="both", padx=30, pady=(0, 30))
        
        # Create tabs
        tab_names = ["Password Strength", "Password Generator", "Form Validator"]
        for tab_name in tab_names:
            self.tabview.add(tab_name)
        
        # Initialize tab contents
        self._initialize_tabs()
    
    def _initialize_tabs(self):
        """Initialize all tab contents"""
        self.strength_tab = PasswordStrengthTab(self.tabview.tab("Password Strength"))
        self.strength_tab.frame.pack(fill="both", expand=True)
        
        self.generator_tab = PasswordGeneratorTab(self.tabview.tab("Password Generator"))
        self.generator_tab.frame.pack(fill="both", expand=True)
        
        self.validator_tab = FormValidatorTab(self.tabview.tab("Form Validator"))
        self.validator_tab.frame.pack(fill="both", expand=True)
    
    def _create_status_bar(self):
        """Create application status bar"""
        self.status_bar = ctk.CTkLabel(
            self.root,
            text="Ready • Professional Web Security Tool Suite v2.0 • Enhanced with Multi-KDF Support",
            font=("Arial", 10),
            text_color="#666666"
        )
        self.status_bar.pack(side="bottom", fill="x", padx=20, pady=(0, 10))
    
    def run(self):
        """Start the application"""
        self.root.mainloop()


def main():
    """Main entry point"""
    try:
        app = WebSecurityTool()
        app.run()
    except Exception as e:
        messagebox.showerror("Application Error", f"Failed to start application:\n{str(e)}")


if __name__ == "__main__":
    main()
