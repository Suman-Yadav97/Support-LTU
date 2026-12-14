"""Shared query scoping for support-request lists and dashboard summaries."""

from flask import abort
from sqlalchemy import select

from app.models import SupportRequest
from app.services.access_control import get_effective_permissions


def visible_support_request_query(user_id):
    """Return a SQL query limited to cases the account is allowed to see.

    Keeping the visibility predicate in one place prevents a summary or a new
    listing from counting records that the detail routes would conceal.
    """
    permissions = get_effective_permissions(user_id)
    query = select(SupportRequest)
    if "support_requests.view_all" in permissions:
        return query
    if "support_requests.view_assigned" in permissions:
        return query.where(SupportRequest.assigned_staff_id == user_id)
    if "support_requests.view_own" in permissions:
        return query.where(SupportRequest.student_id == user_id)
    abort(403)
