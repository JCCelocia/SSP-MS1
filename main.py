import sys
import os
from pathlib import Path
import tkinter as tk
from tkinter import messagebox

# Add current directory to Python path
current_dir = Path(__file__).parent
sys.path.insert(0, str(current_dir))

try:
    import customtkinter as ctk
    import pyperclip
    
    from backend import (
        PasswordStrengthAnalyzer,
        PasswordGenerator, 
        PasswordHasher,
        FormValidator,
        SecurityLogger,
        get_available_kdf_methods
    )
    
    from frontend import WebSecurityTool
    
except ImportError as e:
    error_msg = (
        "Missing Dependencies Error!\n\n"
        "Required packages:\n"
        "- customtkinter\n"
        "- pyperclip\n\n"
        "Install with: pip install customtkinter pyperclip\n\n"
        f"Error: {e}"
    )
    print(error_msg)
    
    try:
        root = tk.Tk()
        root.withdraw()
        messagebox.showerror("Dependencies Error", error_msg)
        root.destroy()
    except:
        pass
    
    sys.exit(1)


def check_optional_dependencies():
    """Check for optional dependencies and show info"""
    optional = []
    missing_optional = []
    
    # Check Argon2
    try:
        import argon2
        optional.append("✓ argon2-cffi (Argon2 hashing available)")
    except ImportError:
        missing_optional.append("• argon2-cffi (for Argon2 password hashing)")
    
    # Check bcrypt
    try:
        import bcrypt
        optional.append("✓ bcrypt (bcrypt hashing available)")
    except ImportError:
        missing_optional.append("• bcrypt (for bcrypt password hashing)")
    
    if optional or missing_optional:
        print("\n" + "=" * 60)
        print("OPTIONAL DEPENDENCIES STATUS")
        print("=" * 60)
        
        if optional:
            print("\nInstalled:")
            for item in optional:
                print(f"  {item}")
        
        if missing_optional:
            print("\nOptional (install for additional features):")
            for item in missing_optional:
                print(f"  {item}")
            print("\nInstall with:")
            print("  pip install argon2-cffi bcrypt")
        
        print("=" * 60 + "\n")


def check_system_requirements():
    """Check if system requirements are met"""
    if sys.version_info < (3, 8):
        return False, ["Python 3.8 or higher is required"]
    
    try:
        root = ctk.CTk()
        root.withdraw()
        root.destroy()
        return True, []
    except Exception as e:
        return False, [f"Cannot initialize GUI: {e}"]


def show_startup_info():
    """Show startup information"""
    print("\n" + "=" * 60)
    print("WEB SECURITY TOOL SUITE v2.0")
    print("=" * 60)
    print("Enhanced Features:")
    print("  • Password Strength Analyzer")
    print("  • Password Generator (1-50 passwords)")
    print("  • Multi-KDF Support (PBKDF2, Argon2, bcrypt)")
    print("  • Configurable PBKDF2 iterations (default: 310,000)")
    print("  • Iteration warnings for NIST 2023 compliance")
    print("  • Export to CSV and JSON")
    print("  • Form Validation & XSS Sanitization")
    print("\nDefault KDF: PBKDF2-HMAC-SHA256")
    print("Default Iterations: 310,000 (NIST 2023 guidance)")
    
    # Show available KDF methods
    methods = get_available_kdf_methods()
    print("\nAvailable KDF Methods:")
    for method, description in methods.items():
        print(f"  • {method}: {description}")
    
    print("=" * 60 + "\n")


def main():
    """Main application entry point"""
    requirements_met, issues = check_system_requirements()
    
    if not requirements_met:
        error_msg = "System Requirements Not Met:\n\n" + "\n".join(f"• {issue}" for issue in issues)
        print(error_msg)
        
        try:
            root = tk.Tk()
            root.withdraw()
            messagebox.showerror("System Requirements Error", error_msg)
            root.destroy()
        except:
            pass
        
        sys.exit(1)
    
    # Check optional dependencies (informational only)
    check_optional_dependencies()
    
    # Show startup info
    show_startup_info()
    
    try:
        app = WebSecurityTool()
        app.run()
        
    except KeyboardInterrupt:
        print("\nApplication interrupted by user")
        sys.exit(0)
        
    except Exception as e:
        error_msg = f"Unexpected error occurred:\n\n{str(e)}"
        print(error_msg)
        
        try:
            root = tk.Tk()
            root.withdraw()
            messagebox.showerror("Application Error", error_msg)
            root.destroy()
        except:
            pass
        
        sys.exit(1)


class SecurityToolUtils:
    """Utility functions for batch operations"""
    
    @staticmethod
    def batch_password_analysis(passwords):
        """Analyze multiple passwords and return results"""
        analyzer = PasswordStrengthAnalyzer()
        results = []
        
        for password in passwords:
            result = analyzer.analyze_strength(password)
            results.append({
                'password': password,
                'strength': result['strength'],
                'score': result['score'],
                'meets_requirements': all(result['requirements'].values())
            })
        
        return results
    
    @staticmethod
    def generate_password_batch(count=10, length=12):
        """Generate multiple passwords for testing"""
        generator = PasswordGenerator()
        return [generator.generate_password(length=length) for _ in range(count)]
    
    @staticmethod  
    def validate_form_data_batch(forms_data):
        """Validate multiple forms at once"""
        validator = FormValidator()
        results = []
        
        for form_data in forms_data:
            result = validator.validate_form(
                form_data.get('username', ''),
                form_data.get('email', ''),
                form_data.get('age', ''),
                form_data.get('message', '')
            )
            results.append(result)
        
        return results


if __name__ == "__main__":
    main()
