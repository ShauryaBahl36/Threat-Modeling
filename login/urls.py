# accounts/urls.py

from django.urls import path
from rest_framework_simplejwt.views import TokenRefreshView
from . import views

urlpatterns = [
    # POST /auth/register/
    # Body: { username, email, password, confirm_password }
    # Returns: user info + { access, refresh } tokens
    path("register/", views.RegisterView.as_view(), name="auth-register"),

    # POST /auth/login/
    # Body: { username, password }
    # Returns: user info + { access, refresh } tokens
    path("login/", views.LoginView.as_view(), name="auth-login"),

    # POST /auth/logout/
    # Header: Authorization: Bearer <access_token>
    # Body: { refresh: "<refresh_token>" }
    # Blacklists the refresh token server-side
    path("logout/", views.LogoutView.as_view(), name="auth-logout"),

    # POST /auth/token/refresh/
    # Body: { refresh: "<refresh_token>" }
    # Returns a new access token (built-in SimpleJWT view)
    path("token/refresh/", TokenRefreshView.as_view(), name="token-refresh"),

    # GET /auth/me/
    # Header: Authorization: Bearer <access_token>
    # Returns current user's profile info
    path("me/", views.MeView.as_view(), name="auth-me"),
]