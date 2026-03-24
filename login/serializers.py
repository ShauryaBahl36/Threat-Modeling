# login/serializers.py

from django.contrib.auth.models import User
from rest_framework import serializers


class RegisterSerializer(serializers.Serializer):
    """
    Validates registration input and creates a new User.

    Why not ModelSerializer?
    We use a plain Serializer so we can:
    1. Add a confirm_password field (not on the model)
    2. Control exactly what gets validated and saved
    3. Avoid accidentally exposing model fields we don't want
    """
    username = serializers.CharField(
        min_length=3,
        max_length=150,
        error_messages={
            "min_length": "Username must be at least 3 characters.",
            "max_length": "Username cannot exceed 150 characters.",
        }
    )
    email = serializers.EmailField(required=True)
    password = serializers.CharField(
        write_only=True,       # Never returned in response output
        min_length=8,
        error_messages={
            "min_length": "Password must be at least 8 characters.",
        }
    )
    confirm_password = serializers.CharField(write_only=True)

    def validate_username(self, value):
        """Check that username is not already taken."""
        if User.objects.filter(username=value).exists():
            raise serializers.ValidationError("This username is already taken.")
        return value

    def validate_email(self, value):
        """Check that email is not already registered."""
        if User.objects.filter(email=value).exists():
            raise serializers.ValidationError("An account with this email already exists.")
        return value

    def validate(self, data):
        """Cross-field validation: passwords must match."""
        if data["password"] != data["confirm_password"]:
            raise serializers.ValidationError({"confirm_password": "Passwords do not match."})
        return data

    def save(self):
        """
        Creates the user using Django's create_user() helper.
        IMPORTANT: Always use create_user() — it hashes the password using
        Django's configured hasher (PBKDF2 by default). Never store raw passwords.
        """
        user = User.objects.create_user(
            username=self.validated_data["username"],
            email=self.validated_data["email"],
            password=self.validated_data["password"],
        )
        return user


class LoginSerializer(serializers.Serializer):
    """
    Validates login input fields only.
    Actual credential checking happens in the view via authenticate().
    """
    username = serializers.CharField()
    password = serializers.CharField(write_only=True)