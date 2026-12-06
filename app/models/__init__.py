
# Export models from this package so database setup and migration
# commands can import them from one consistent location.
from app.models.user import User

__all__ = ["User"]
