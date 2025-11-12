import sys
import os
from pathlib import Path

# Add current directory to Python path
current_dir = Path(__file__).parent
sys.path.insert(0, str(current_dir))

try:
    import customtkinter as ctk
    import pyperclip
    import tkinter as tk
    from tkinter import messagebox
    
    from backend import (
        PasswordStrengthAnalyzer,
        PasswordGenerator, 
        PasswordHasher,
        FormValidator,
        SecurityLogger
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
    
    try:
        app = WebSecurityTool()
        app.run()
        
    except KeyboardInterrupt:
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
                form_data.get('name', ''),
                form_data.get('email', ''),
                form_data.get('age', ''),
                form_data.get('message', '')
            )
            results.append(result)
        
        return results


if __name__ == "__main__":
    main()