import os
import re
import html
import secrets
import string
import hashlib
from datetime import datetime
from typing import Dict, List, Any, Tuple, Optional


class PasswordStrengthAnalyzer:
    """Backend class for password strength analysis"""
    
    STRENGTH_THRESHOLDS = {
        'very_strong': 85,
        'strong': 70,
        'moderate': 50,
        'weak': 30
    }
    
    SCORING_WEIGHTS = {
        'length_basic': 20,
        'length_bonus': 10,
        'uppercase': 15,
        'lowercase': 15,
        'digits': 15,
        'special': 25
    }
    
    @classmethod
    def analyze_strength(cls, password: str) -> Dict[str, Any]:
        """Analyze password strength and return detailed results"""
        if not password:
            return {
                'strength': 'Empty',
                'score': 0,
                'feedback': ['Password cannot be empty'],
                'requirements': cls._get_empty_requirements()
            }
        
        requirements = cls._check_requirements(password)
        score = cls._calculate_score(password, requirements)
        strength = cls._determine_strength(score)
        feedback = cls._generate_feedback(requirements, len(password))
        
        return {
            'strength': strength,
            'score': score,
            'feedback': feedback,
            'requirements': requirements
        }
    
    @staticmethod
    def _get_empty_requirements() -> Dict[str, bool]:
        """Return empty requirements dict"""
        return {
            'length': False,
            'uppercase': False,
            'lowercase': False,
            'digits': False,
            'special': False
        }
    
    @staticmethod
    def _check_requirements(password: str) -> Dict[str, bool]:
        """Check password against requirements"""
        return {
            'length': len(password) >= 8,
            'uppercase': bool(re.search(r'[A-Z]', password)),
            'lowercase': bool(re.search(r'[a-z]', password)),
            'digits': bool(re.search(r'[0-9]', password)),
            'special': bool(re.search(r'[!@#$%^&*()\-_+=\[\]{};:,.?/]', password))
        }
    
    @classmethod
    def _calculate_score(cls, password: str, requirements: Dict[str, bool]) -> int:
        """Calculate password score based on requirements"""
        score = 0
        length = len(password)
        
        if requirements['length']:
            score += cls.SCORING_WEIGHTS['length_basic']
        if length >= 12:
            score += cls.SCORING_WEIGHTS['length_bonus']
        
        for req_type in ['uppercase', 'lowercase', 'digits', 'special']:
            if requirements[req_type]:
                score += cls.SCORING_WEIGHTS[req_type]
        
        return score
    
    @classmethod
    def _determine_strength(cls, score: int) -> str:
        """Determine strength level based on score"""
        if score >= cls.STRENGTH_THRESHOLDS['very_strong']:
            return 'Very Strong'
        elif score >= cls.STRENGTH_THRESHOLDS['strong']:
            return 'Strong'
        elif score >= cls.STRENGTH_THRESHOLDS['moderate']:
            return 'Moderate'
        elif score >= cls.STRENGTH_THRESHOLDS['weak']:
            return 'Weak'
        else:
            return 'Very Weak'
    
    @staticmethod
    def _generate_feedback(requirements: Dict[str, bool], length: int) -> List[str]:
        """Generate feedback messages based on requirements"""
        feedback = []
        
        if not requirements['length']:
            feedback.append('Use at least 8 characters')
        elif length < 12:
            feedback.append('Consider using 12+ characters for better security')
        
        requirement_messages = {
            'uppercase': 'Add uppercase letters (A-Z)',
            'lowercase': 'Add lowercase letters (a-z)',
            'digits': 'Add numbers (0-9)',
            'special': 'Add special characters (!@#$%^&*())'
        }
        
        for req_type, message in requirement_messages.items():
            if not requirements[req_type]:
                feedback.append(message)
        
        if not feedback:
            feedback.append('Excellent! Password meets all security requirements')
        
        return feedback


class PasswordGenerator:
    """Backend class for secure password generation"""
    
    SPECIAL_CHARS = "!@#$%^&*()-_=+[]{};:,.?/"
    AMBIGUOUS_CHARS = {
        'lowercase': 'lo',
        'uppercase': 'IO',
        'digits': '01'
    }
    
    @classmethod
    def generate_password(cls, length: int = None, 
                         include_uppercase: bool = True,
                         include_lowercase: bool = True,
                         include_digits: bool = True,
                         include_special: bool = True,
                         exclude_ambiguous: bool = False) -> str:
        """Generate a secure password with specified criteria"""
        
        if length is None:
            length = secrets.randbelow(9) + 8
        
        if length < 4:
            raise ValueError("Password length must be at least 4 characters")
        
        pool, mandatory_chars = cls._build_character_pool(
            include_uppercase, include_lowercase, include_digits, 
            include_special, exclude_ambiguous
        )
        
        if not pool:
            raise ValueError("At least one character type must be selected")
        
        return cls._generate_from_pool(pool, mandatory_chars, length)
    
    @classmethod
    def _build_character_pool(cls, uppercase: bool, lowercase: bool, 
                            digits: bool, special: bool, 
                            exclude_ambiguous: bool) -> Tuple[str, List[str]]:
        """Build character pool and mandatory characters"""
        pool = ""
        mandatory_chars = []
        
        char_sets = {
            'lowercase': (lowercase, string.ascii_lowercase),
            'uppercase': (uppercase, string.ascii_uppercase),
            'digits': (digits, string.digits),
            'special': (special, cls.SPECIAL_CHARS)
        }
        
        for char_type, (include, chars) in char_sets.items():
            if include:
                if exclude_ambiguous and char_type in cls.AMBIGUOUS_CHARS:
                    for char in cls.AMBIGUOUS_CHARS[char_type]:
                        chars = chars.replace(char, '')
                
                pool += chars
                if chars:  # Only add if chars remain after filtering
                    mandatory_chars.append(secrets.choice(chars))
        
        return pool, mandatory_chars
    
    @staticmethod
    def _generate_from_pool(pool: str, mandatory_chars: List[str], length: int) -> str:
        """Generate password from character pool"""
        remaining_length = max(0, length - len(mandatory_chars))
        password_chars = mandatory_chars + [
            secrets.choice(pool) for _ in range(remaining_length)
        ]
        
        secrets.SystemRandom().shuffle(password_chars)
        return ''.join(password_chars)
    
    @classmethod
    def generate_multiple(cls, count: int, **kwargs) -> List[str]:
        """Generate multiple passwords"""
        return [cls.generate_password(**kwargs) for _ in range(count)]


class PasswordHasher:
    """Backend class for password hashing operations"""
    
    DEFAULT_PBKDF2_ITERATIONS = 100_000
    SALT_LENGTH = 16
    
    @staticmethod
    def sha256_hash(password: str) -> str:
        """Generate SHA-256 hash"""
        return hashlib.sha256(password.encode('utf-8')).hexdigest()
    
    @classmethod
    def pbkdf2_hash(cls, password: str, iterations: int = None) -> Dict[str, str]:
        """Generate PBKDF2-HMAC-SHA256 hash with salt"""
        if iterations is None:
            iterations = cls.DEFAULT_PBKDF2_ITERATIONS
            
        salt = os.urandom(cls.SALT_LENGTH)
        dk = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, iterations)
        
        return {
            'hash': dk.hex(),
            'salt': salt.hex(),
            'iterations': str(iterations),
            'full_hash': f"pbkdf2_sha256${iterations}${salt.hex()}${dk.hex()}"
        }
    
    @classmethod
    def hash_password(cls, password: str) -> Dict[str, str]:
        """Generate multiple hash types for a password"""
        return {
            'sha256': cls.sha256_hash(password),
            'pbkdf2': cls.pbkdf2_hash(password)
        }


class FormValidator:
    """Backend class for form validation and sanitization"""
    
    EMAIL_PATTERN = re.compile(r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$')
    SCRIPT_PATTERN = re.compile(r'<script[^>]*>.*?</script>', re.IGNORECASE | re.DOTALL)
    HTML_TAG_PATTERN = re.compile(r'<[^>]+>')
    
    DANGEROUS_ATTRS = ['onload', 'onclick', 'onmouseover', 'onerror', 'onchange']
    AGE_LIMITS = {'min': 18, 'max': 120}
    
    @classmethod
    def validate_email(cls, email: str) -> Tuple[bool, str]:
        """Validate email format"""
        if not email:
            return False, "Email is required"
        
        if not cls.EMAIL_PATTERN.match(email):
            return False, "Invalid email format"
        
        return True, ""
    
    @classmethod
    def validate_age(cls, age_str: str) -> Tuple[bool, str]:
        """Validate age input"""
        if not age_str.strip():
            return True, ""
        
        try:
            age = int(age_str)
            if age < cls.AGE_LIMITS['min']:
                return False, f"You must be at least {cls.AGE_LIMITS['min']} years old"
            elif age > cls.AGE_LIMITS['max']:
                return False, f"Please enter a realistic age (maximum {cls.AGE_LIMITS['max']} years)"
            return True, ""
        except ValueError:
            return False, "Age must be a valid number"
    
    @classmethod
    def sanitize_input(cls, text: str) -> Dict[str, Any]:
        """Sanitize input text for XSS prevention"""
        if not text:
            return {'sanitized': '', 'was_modified': False, 'removed_elements': []}
        
        original = text
        removed_elements = []
        
        # Remove script tags
        script_matches = cls.SCRIPT_PATTERN.findall(text)
        if script_matches:
            removed_elements.extend(['<script> tags'] * len(script_matches))
            text = cls.SCRIPT_PATTERN.sub('', text)
        
        # Remove dangerous attributes
        for attr in cls.DANGEROUS_ATTRS:
            pattern = re.compile(rf'{attr}\s*=\s*["\'][^"\']*["\']', re.IGNORECASE)
            matches = pattern.findall(text)
            if matches:
                removed_elements.extend([f'{attr} attributes'] * len(matches))
                text = pattern.sub('', text)
        
        # Remove HTML tags
        html_tags = cls.HTML_TAG_PATTERN.findall(text)
        if html_tags:
            removed_elements.extend(['HTML tags'] * len(html_tags))
            text = cls.HTML_TAG_PATTERN.sub('', text)
        
        # Escape remaining HTML entities
        text = html.escape(text)
        
        return {
            'sanitized': text.strip(),
            'was_modified': original != text,
            'removed_elements': list(set(removed_elements))
        }
    
    @classmethod
    def validate_form(cls, name: str, email: str, age: str, message: str) -> Dict[str, Any]:
        """Comprehensive form validation"""
        errors = []
        warnings = []
        sanitized_data = {}
        
        # Validate name
        if not name.strip():
            errors.append("Name is required")
        else:
            name_result = cls.sanitize_input(name)
            sanitized_data['name'] = name_result['sanitized']
            if name_result['was_modified']:
                warnings.append(
                    f"Name field sanitized - removed: {', '.join(name_result['removed_elements'])}"
                )
        
        # Validate email
        email_valid, email_error = cls.validate_email(email)
        if not email_valid:
            errors.append(email_error)
        else:
            sanitized_data['email'] = email.strip()
        
        # Validate age
        age_valid, age_error = cls.validate_age(age)
        if not age_valid:
            errors.append(age_error)
        else:
            sanitized_data['age'] = int(age.strip()) if age.strip() else None
        
        # Sanitize message
        if message.strip():
            message_result = cls.sanitize_input(message)
            sanitized_data['message'] = message_result['sanitized']
            if message_result['was_modified']:
                warnings.append(
                    f"Message field sanitized - removed: {', '.join(message_result['removed_elements'])}"
                )
        else:
            sanitized_data['message'] = None
        
        return {
            'is_valid': len(errors) == 0,
            'errors': errors,
            'warnings': warnings,
            'data': sanitized_data
        }


class SecurityLogger:
    """Backend class for logging security events"""
    
    @staticmethod
    def log_password_generation(password: str, hashes: Dict[str, Any] = None) -> str:
        """Log password generation event"""
        timestamp = datetime.now().isoformat()
        strength = PasswordStrengthAnalyzer.analyze_strength(password)['strength']
        
        log_entry = f"Generated password at {timestamp} - Length: {len(password)}, Strength: {strength}"
        
        return log_entry
    
    @staticmethod
    def log_form_validation(result: Dict[str, Any]) -> str:
        """Log form validation event"""
        timestamp = datetime.now().isoformat()
        status = "SUCCESS" if result['is_valid'] else "FAILED"
        error_count = len(result['errors'])
        warning_count = len(result['warnings'])
        
        return f"Form validation at {timestamp} - Status: {status}, Errors: {error_count}, Warnings: {warning_count}"