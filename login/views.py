# login/views.py

from django.contrib.auth.models import User
from rest_framework.views import APIView
from rest_framework.response import Response
from rest_framework import status, permissions
from rest_framework_simplejwt.tokens import RefreshToken
from rest_framework_simplejwt.exceptions import TokenError
from rest_framework_simplejwt.authentication import JWTAuthentication
from django.contrib.auth import authenticate
from .serializers import RegisterSerializer, LoginSerializer


class RegisterView(APIView):
    """
    POST /auth/register/
    Creates a new user account and returns JWT tokens immediately.
    No authentication required (permission = AllowAny).
    """
    authentication_classes = []
    permission_classes = [permissions.AllowAny]

    def post(self, request):
        serializer = RegisterSerializer(data=request.data)

        if not serializer.is_valid():
            return Response(
                {"errors": serializer.errors},
                status=status.HTTP_400_BAD_REQUEST
            )

        user = serializer.save()

        # Generate a JWT token pair for the newly created user
        refresh = RefreshToken.for_user(user)

        return Response({
            "message": "Account created successfully.",
            "user": {
                "id": user.id,
                "username": user.username,
                "email": user.email,
            },
            "tokens": {
                "refresh": str(refresh),
                "access": str(refresh.access_token),
            }
        }, status=status.HTTP_201_CREATED)


class LoginView(APIView):
    """
    POST /auth/login/
    Authenticates credentials and returns a JWT token pair.
    No authentication required (permission = AllowAny).
    """
    authentication_classes = []
    permission_classes = [permissions.AllowAny]

    def post(self, request):
        serializer = LoginSerializer(data=request.data)

        if not serializer.is_valid():
            return Response(
                {"errors": serializer.errors},
                status=status.HTTP_400_BAD_REQUEST
            )

        username = serializer.validated_data["username"]
        password = serializer.validated_data["password"]

        # Django's built-in authenticate checks the username/password
        # against the database using the configured password hasher (bcrypt/PBKDF2).
        user = authenticate(request, username=username, password=password)

        if user is None:
            return Response(
                {"error": "Invalid username or password."},
                status=status.HTTP_401_UNAUTHORIZED
            )

        if not user.is_active:
            return Response(
                {"error": "This account has been deactivated."},
                status=status.HTTP_403_FORBIDDEN
            )

        # Generate fresh JWT tokens for this session
        refresh = RefreshToken.for_user(user)

        return Response({
            "message": "Login successful.",
            "user": {
                "id": user.id,
                "username": user.username,
                "email": user.email,
            },
            "tokens": {
                "refresh": str(refresh),
                "access": str(refresh.access_token),
            }
        }, status=status.HTTP_200_OK)


class LogoutView(APIView):
    """
    POST /auth/logout/
    Blacklists the provided refresh token, making it permanently invalid.
    Requires a valid access token in the Authorization header.

    How token blacklisting works:
    - SimpleJWT maintains a BlacklistedToken table in the database.
    - Once a refresh token is blacklisted, calling /token/refresh/ with it
      will be rejected — the user is fully logged out server-side.
    - The access token remains valid until it naturally expires (usually 5-15 min),
      which is acceptable since access tokens are short-lived by design.
    """
    authentication_classes = [JWTAuthentication]
    permission_classes = [permissions.IsAuthenticated]

    def post(self, request):
        refresh_token = request.data.get("refresh")

        if not refresh_token:
            return Response(
                {"error": "Refresh token is required to logout."},
                status=status.HTTP_400_BAD_REQUEST
            )

        try:
            # Load the token object — this validates its structure and signature
            token = RefreshToken(refresh_token)

            # Blacklist it. SimpleJWT writes a row to the
            # token_blacklist_blacklistedtoken table.
            token.blacklist()

            return Response(
                {"message": "Logged out successfully. Token has been invalidated."},
                status=status.HTTP_205_RESET_CONTENT
            )

        except TokenError as e:
            # Raised if token is already expired, malformed, or already blacklisted
            return Response(
                {"error": f"Token error: {str(e)}"},
                status=status.HTTP_400_BAD_REQUEST
            )


class MeView(APIView):
    """
    GET /auth/me/
    Returns the currently authenticated user's profile.
    Used by the frontend to verify the stored token is still valid
    and to retrieve user info without re-logging in.
    """
    authentication_classes = [JWTAuthentication]
    permission_classes = [permissions.IsAuthenticated]

    def get(self, request):
        user = request.user
        return Response({
            "id": user.id,
            "username": user.username,
            "email": user.email,
            "date_joined": user.date_joined,
            "is_staff": user.is_staff,
        }, status=status.HTTP_200_OK)
