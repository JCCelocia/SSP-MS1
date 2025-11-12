import customtkinter as ctk
import tkinter as tk
from tkinter import messagebox
import pyperclip
from backend import (
    PasswordStrengthAnalyzer, PasswordGenerator, PasswordHasher,
    FormValidator, SecurityLogger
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
    """Password generator and hasher tab"""
    
    def __init__(self, parent):
        self.frame = ctk.CTkFrame(parent, fg_color="transparent")
        self.generator = PasswordGenerator()
        self.hasher = PasswordHasher()
        self.logger = SecurityLogger()
        self.setup_ui()
    
    def setup_ui(self):
        title = ctk.CTkLabel(
            self.frame,
            text="Password Generator & Hasher",
            font=("Arial", 24, "bold")
        )
        title.pack(pady=(20, 30))
        
        main_container = ctk.CTkFrame(self.frame, fg_color="transparent")
        main_container.pack(fill="both", expand=True, padx=20)
        
        left_frame = ctk.CTkFrame(main_container)
        left_frame.pack(side="left", fill="both", expand=True, padx=(0, 10))
        self._setup_generation_options(left_frame)
        
        right_frame = ctk.CTkFrame(main_container)
        right_frame.pack(side="right", fill="both", expand=True, padx=(10, 0))
        self._setup_results_section(right_frame)
    
    def _setup_generation_options(self, parent):
        """Setup password generation options"""
        ctk.CTkLabel(
            parent,
            text="Generation Options",
            font=("Arial", 18, "bold")
        ).pack(pady=(20, 20))
        
        self._create_length_setting(parent)
        self._create_character_options(parent)
        self._create_generation_buttons(parent)
    
    def _create_length_setting(self, parent):
        """Create password length setting"""
        length_frame = ctk.CTkFrame(parent, fg_color="transparent")
        length_frame.pack(fill="x", padx=20, pady=(0, 15))
        
        ctk.CTkLabel(length_frame, text="Password Length:", font=("Arial", 12, "bold")).pack(anchor="w")
        self.length_var = ctk.StringVar(value="12")
        length_entry = ctk.CTkEntry(length_frame, textvariable=self.length_var, width=100)
        length_entry.pack(anchor="w", pady=(5, 0))
    
    def _create_character_options(self, parent):
        """Create character type options"""
        options_frame = ctk.CTkFrame(parent, fg_color="transparent")
        options_frame.pack(fill="x", padx=20, pady=(0, 15))
        
        ctk.CTkLabel(options_frame, text="Include Characters:", font=("Arial", 12, "bold")).pack(anchor="w", pady=(0, 10))
        
        self.uppercase_var = ctk.BooleanVar(value=True)
        self.lowercase_var = ctk.BooleanVar(value=True)
        self.digits_var = ctk.BooleanVar(value=True)
        self.special_var = ctk.BooleanVar(value=True)
        self.exclude_ambiguous_var = ctk.BooleanVar(value=False)
        
        checkboxes = [
            (self.uppercase_var, "Uppercase (A-Z)"),
            (self.lowercase_var, "Lowercase (a-z)"),
            (self.digits_var, "Digits (0-9)"),
            (self.special_var, "Special (!@#$%^&*)"),
            (self.exclude_ambiguous_var, "Exclude ambiguous (0,O,l,1)")
        ]
        
        for var, text in checkboxes:
            ctk.CTkCheckBox(options_frame, text=text, variable=var).pack(anchor="w", pady=2)
    
    def _create_generation_buttons(self, parent):
        """Create generation control buttons"""
        button_frame = ctk.CTkFrame(parent, fg_color="transparent")
        button_frame.pack(fill="x", padx=20, pady=(20, 0))
        
        ctk.CTkButton(
            button_frame,
            text="Generate Password",
            command=self.generate_single_password,
            height=40,
            font=("Arial", 14, "bold")
        ).pack(fill="x", pady=(0, 10))
        
        ctk.CTkButton(
            button_frame,
            text="Generate Multiple (5)",
            command=self.generate_multiple_passwords,
            height=35,
            font=("Arial", 12)
        ).pack(fill="x")
    
    def _setup_results_section(self, parent):
        """Setup results display section"""
        ctk.CTkLabel(
            parent,
            text="Generated Passwords & Hashes",
            font=("Arial", 18, "bold")
        ).pack(pady=(20, 20))
        
        self.password_text = ctk.CTkTextbox(
            parent,
            height=150,
            font=("Courier", 18)
        )
        self.password_text.pack(fill="x", padx=20, pady=(0, 10))
        
        self._create_action_buttons(parent)
        
        ctk.CTkLabel(
            parent,
            text="Hash Results:",
            font=("Arial", 18, "bold")
        ).pack(anchor="w", padx=20, pady=(15, 5))
        
        self.hash_text = ctk.CTkTextbox(
            parent,
            height=120,
            font=("Courier", 18)
        )
        self.hash_text.pack(fill="both", expand=True, padx=20, pady=(0, 20))
    
    def _create_action_buttons(self, parent):
        """Create action buttons for password operations"""
        action_frame = ctk.CTkFrame(parent, fg_color="transparent")
        action_frame.pack(fill="x", padx=20, pady=(0, 10))
        
        button_style = {"height": 35, "font": ("Arial", 11)}
        
        ctk.CTkButton(
            action_frame,
            text="Copy Password",
            command=self.copy_password,
            **button_style
        ).pack(side="left", padx=(0, 5))
        
        ctk.CTkButton(
            action_frame,
            text="Hash Password",
            command=self.hash_current_password,
            **button_style
        ).pack(side="left", padx=5)
        
        ctk.CTkButton(
            action_frame,
            text="Clear All",
            command=self.clear_results,
            **button_style
        ).pack(side="right")
    
    def generate_single_password(self):
        """Generate a single password"""
        try:
            password = self._generate_password()
            self.password_text.delete("1.0", "end")
            self.password_text.insert("1.0", password)
        except Exception as e:
            messagebox.showerror("Error", str(e))
    
    def generate_multiple_passwords(self):
        """Generate multiple passwords"""
        try:
            passwords = self.generator.generate_multiple(5, **self._get_generation_params())
            self.password_text.delete("1.0", "end")
            password_list = "\n".join(f"{i+1}. {pwd}" for i, pwd in enumerate(passwords))
            self.password_text.insert("1.0", password_list)
        except Exception as e:
            messagebox.showerror("Error", str(e))
    
    def _generate_password(self):
        """Generate password with current settings"""
        return self.generator.generate_password(**self._get_generation_params())
    
    def _get_generation_params(self):
        """Get current generation parameters"""
        return {
            'length': int(self.length_var.get()),
            'include_uppercase': self.uppercase_var.get(),
            'include_lowercase': self.lowercase_var.get(),
            'include_digits': self.digits_var.get(),
            'include_special': self.special_var.get(),
            'exclude_ambiguous': self.exclude_ambiguous_var.get()
        }
    
    def copy_password(self):
        """Copy password to clipboard"""
        try:
            content = self.password_text.get("1.0", "end-1c").strip()
            if not content:
                messagebox.showwarning("Warning", "No password to copy!")
                return
            
            password = self._extract_first_password(content)
            pyperclip.copy(password)
            messagebox.showinfo("Success", "Password copied to clipboard!")
        except Exception as e:
            messagebox.showerror("Error", f"Could not copy password: {str(e)}")
    
    def _extract_first_password(self, content):
        """Extract first password from content"""
        first_line = content.split('\n')[0]
        if any(first_line.startswith(f"{i}.") for i in range(1, 6)):
            return first_line.split(' ', 1)[1]
        return first_line
    
    def hash_current_password(self):
        """Hash the current password"""
        try:
            content = self.password_text.get("1.0", "end-1c").strip()
            if not content:
                messagebox.showwarning("Warning", "No password to hash!")
                return
            
            password = self._extract_first_password(content)
            hashes = self.hasher.hash_password(password)
            
            hash_display = self._format_hash_display(password, hashes)
            self.hash_text.delete("1.0", "end")
            self.hash_text.insert("1.0", hash_display)
        except Exception as e:
            messagebox.showerror("Error", f"Could not hash password: {str(e)}")
    
    def _format_hash_display(self, password, hashes):
        """Format hash results for display"""
        pbkdf2_data = hashes['pbkdf2']
        return (
            f"Password: {password}\n\n"
            f"SHA-256:\n{hashes['sha256']}\n\n"
            f"PBKDF2 (Salt): {pbkdf2_data['salt']}\n"
            f"PBKDF2 (Hash): {pbkdf2_data['hash']}\n"
            f"PBKDF2 (Full): {pbkdf2_data['full_hash']}\n"
            f"Iterations: {pbkdf2_data['iterations']}"
        )
    
    def clear_results(self):
        """Clear all results"""
        self.password_text.delete("1.0", "end")
        self.hash_text.delete("1.0", "end")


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
        self._create_input_field(parent, "Name *", "name_entry", "Enter full name")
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
        ).pack(pady=(20, 20))
        
        self.status_label = ctk.CTkLabel(
            parent,
            text="Status: Not validated",
            font=("Arial", 14, "bold"),
            text_color="#888888"
        )
        self.status_label.pack(pady=(0, 15))
        
        self.results_text = ctk.CTkTextbox(
            parent,
            height=400,
            font=("Arial", 11)
        )
        self.results_text.pack(fill="both", expand=True, padx=20, pady=(0, 20))
    
    def validate_form(self):
        """Validate the form data"""
        form_data = self._get_form_data()
        result = self.validator.validate_form(**form_data)
        
        self._update_status_display(result['is_valid'])
        self._display_validation_results(result)
    
    def _get_form_data(self):
        """Get current form data"""
        return {
            'name': self.name_entry.get(),
            'email': self.email_entry.get(),
            'age': self.age_entry.get(),
            'message': self.message_text.get("1.0", "end-1c")
        }
    
    def _update_status_display(self, is_valid):
        """Update validation status display"""
        if is_valid:
            self.status_label.configure(
                text="✓ Validation Successful",
                text_color="#4CAF50"
            )
        else:
            self.status_label.configure(
                text="✗ Validation Failed",
                text_color="#F44336"
            )
    
    def _display_validation_results(self, result):
        """Display validation results"""
        display_text = self._format_validation_results(result)
        self.results_text.delete("1.0", "end")
        self.results_text.insert("1.0", display_text)
    
    def _format_validation_results(self, result):
        """Format validation results for display"""
        lines = ["=== FORM VALIDATION RESULTS ===\n"]
        
        status = "VALID" if result['is_valid'] else "INVALID"
        lines.append(f"Status: {status}\n")
        
        if result['errors']:
            lines.append("\n🚨 ERRORS:")
            lines.extend(f"  • {error}" for error in result['errors'])
            lines.append("")
        
        if result['warnings']:
            lines.append("\n⚠️ SECURITY WARNINGS:")
            lines.extend(f"  • {warning}" for warning in result['warnings'])
            lines.append("")
        
        if result['is_valid']:
            lines.append("\n✅ SANITIZED DATA:")
            data = result['data']
            lines.extend([
                f"  Name: {data.get('name', 'N/A')}",
                f"  Email: {data.get('email', 'N/A')}",
                f"  Age: {data.get('age', 'Not provided')}"
            ])
            
            message = data.get('message', 'Not provided')
            if len(message) > 50:
                message = message[:50] + "..."
            lines.append(f"  Message: {message}")
        
        return "\n".join(lines)
    
    def load_test_data(self):
        """Load test data with XSS attempts"""
        self.clear_form()
        
        test_data = {
            'name': "John <script>alert('XSS')</script> Doe",
            'email': "test@example.com",
            'age': "25",
            'message': (
                "Hello! <b>Bold text</b> and <script>alert('Malicious!')</script> "
                "Also trying <img src=x onerror=alert('XSS')> and "
                "<a href='javascript:alert(\"XSS\")'>Click me</a> attacks."
            )
        }
        
        self.name_entry.insert(0, test_data['name'])
        self.email_entry.insert(0, test_data['email'])
        self.age_entry.insert(0, test_data['age'])
        self.message_text.insert("1.0", test_data['message'])
    
    def clear_form(self):
        """Clear all form fields"""
        self.name_entry.delete(0, "end")
        self.email_entry.delete(0, "end")
        self.age_entry.delete(0, "end")
        self.message_text.delete("1.0", "end")
        self.results_text.delete("1.0", "end")
        self.status_label.configure(
            text="Status: Not validated",
            text_color="#888888"
        )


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
            text="Password Analysis • Generation • Form Validation • XSS Protection",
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
            text="Ready • Professional Web Security Tool Suite v1.0",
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