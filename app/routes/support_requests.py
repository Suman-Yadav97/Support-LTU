from flask import Blueprint, abort, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required
from sqlalchemy import select

from app.extensions import db
from app.models import (
    AuditLog,
    Role,
    SupportRequest,
    SupportRequestComment,
    SupportRequestStatusHistory,
    User,
    UserRole,
)
from app.models.support_request import REQUEST_STATUSES, SUPPORT_TYPES
from app.services.access_control import get_effective_permissions, get_role_name, require_permission
from app.services.email_security import decrypt_email
from app.services.user_display import get_display_name
from app.services.support_request_access import visible_support_request_query


support_requests_bp = Blueprint("support_requests", __name__, url_prefix="/support-requests")


@support_requests_bp.after_request
def prevent_case_data_caching(response):
    # Case details can contain confidential personal information.
    response.headers["Cache-Control"] = "no-store, no-cache, private"
    response.headers["Pragma"] = "no-cache"
    return response


def _query_visible_requests(user_id):
    """Build the role-scoped query shared by lists and object lookups.

    Keeping owner and assignment predicates in SQL reduces the risk that a
    future route fetches an unscoped case and creates an IDOR.
    """
    return visible_support_request_query(user_id)


def _visible_request(request_id):
    """Use the scoped query for detail and mutation routes to prevent IDOR."""
    record = db.session.scalar(
        _query_visible_requests(current_user.id).where(SupportRequest.id == request_id)
    )
    if record is None:
        abort(404)
    return record


def _identity(user):
    return get_display_name(user)


def _audit(action, record, reason):
    """Audit case operations without copying confidential narrative text."""
    db.session.add(AuditLog(
        actor_user_id=current_user.id,
        actor_role=get_role_name(current_user.id),
        action=action,
        target_type="SupportRequest",
        target_id=str(record.id),
        result="SUCCESS",
        reason=reason,
        ip_address=request.remote_addr,
    ))


@support_requests_bp.route("")
@login_required
@require_permission("support_requests.module")
def list_requests():
    """List only requests the current role and Access Groups permit."""
    query = _query_visible_requests(current_user.id).order_by(
        SupportRequest.created_at.desc(), SupportRequest.id.desc(),
    )
    status = request.args.get("status", "")
    if status in REQUEST_STATUSES:
        query = query.where(SupportRequest.status == status)
    page = max(request.args.get("page", 1, type=int) or 1, 1)
    page_size = 25
    total = db.session.scalar(select(db.func.count()).select_from(query.subquery())) or 0
    records = db.session.scalars(query.offset((page - 1) * page_size).limit(page_size)).all()
    permissions = get_effective_permissions(current_user.id)
    rows = []
    for record in records:
        rows.append({
            "id": record.id,
            "type": SUPPORT_TYPES[record.support_type],
            "student_name": _identity(record.student),
            "student_email": decrypt_email(record.student.email_ciphertext, record.student.email_nonce, record.student.email_key_version),
            "status": record.status,
        })
    return render_template(
        "support_requests/list.html", requests=rows,
        statuses=REQUEST_STATUSES, status_filter=status, page=page,
        pages=max((total + page_size - 1) // page_size, 1),
        can_submit=(
            get_role_name(current_user.id) == "Student"
            and "support_requests.submit" in permissions
        ),
    )


@support_requests_bp.route("/new", methods=["GET", "POST"])
@login_required
@require_permission("support_requests.submit")
def create_request():
    """Accept a bounded support description from the authenticated student."""
    # The permission ceiling currently restricts submission to Students; keep
    # the role check explicit so a future policy change cannot expose this form.
    if get_role_name(current_user.id) != "Student":
        abort(403)
    if request.method == "POST":
        support_type = request.form.get("support_type", "")
        details = request.form.get("details", "").strip()
        if support_type not in SUPPORT_TYPES or not 20 <= len(details) <= 10000:
            flash("Choose a support type and provide details between 20 and 10,000 characters.", "error")
            return render_template("support_requests/new.html", support_types=SUPPORT_TYPES), 400
        record = SupportRequest(
            student_id=current_user.id,
            support_type=support_type,
            details=details,
            status="Active",
        )
        db.session.add(record)
        db.session.flush()
        db.session.add(SupportRequestStatusHistory(
            support_request_id=record.id,
            actor_user_id=current_user.id,
            previous_status=None,
            new_status="Active",
            comment="Request submitted by the student.",
        ))
        _audit("SUPPORT_REQUEST_CREATED", record, "Student submitted a support request.")
        db.session.commit()
        flash("Your support request has been submitted.", "success")
        return redirect(url_for("support_requests.list_requests"))
    return render_template("support_requests/new.html", support_types=SUPPORT_TYPES)


@support_requests_bp.route("/<int:request_id>")
@login_required
@require_permission("support_requests.module")
def detail(request_id):
    """Display an authorized case, including comments visible to its owner."""
    record = _visible_request(request_id)
    permissions = get_effective_permissions(current_user.id)
    role_name = get_role_name(current_user.id)
    staff_accounts = []
    if "support_requests.assign" in permissions:
        staff_role = db.session.scalar(select(Role).where(Role.name == "Staff"))
        if staff_role is not None:
            staff_accounts = db.session.scalars(
                select(User).join(UserRole, UserRole.user_id == User.id)
                .where(UserRole.role_id == staff_role.id, User.status == "ACTIVE")
                .order_by(User.last_name, User.first_name, User.id)
            ).all()
    case_people = {
        person.id: person
        for person in (
            [comment.author for comment in record.comments]
            + [event.actor for event in record.history]
        )
        if person is not None
    }
    return render_template(
        "support_requests/detail.html", request_record=record,
        support_type=SUPPORT_TYPES[record.support_type],
        student_name=_identity(record.student),
        student_email=decrypt_email(record.student.email_ciphertext, record.student.email_nonce, record.student.email_key_version),
        assigned_name=_identity(record.assigned_staff) if record.assigned_staff else "Unassigned",
        staff_accounts=staff_accounts,
        staff_names={staff.id: get_display_name(staff) for staff in staff_accounts},
        case_person_names={person_id: get_display_name(person) for person_id, person in case_people.items()},
        statuses=REQUEST_STATUSES,
        can_comment=("support_requests.comment" in permissions and role_name in {"Staff", "Admin", "Superadmin"}),
        can_change_status="support_requests.change_status" in permissions,
        can_assign="support_requests.assign" in permissions,
    )


@support_requests_bp.route("/<int:request_id>/comment", methods=["POST"])
@login_required
@require_permission("support_requests.comment")
def add_comment(request_id):
    """Add a comment only when the author may access and work this case."""
    record = _visible_request(request_id)
    if get_role_name(current_user.id) == "Staff" and record.assigned_staff_id != current_user.id:
        abort(404)
    body = request.form.get("comment", "").strip()
    if not 1 <= len(body) <= 5000:
        flash("Comments must contain between 1 and 5,000 characters.", "error")
    else:
        db.session.add(SupportRequestComment(
            support_request_id=record.id, author_user_id=current_user.id, body=body,
        ))
        # Comment text stays in the case record visible to its owner and
        # authorized caseworkers instead of being duplicated into broad audit.
        _audit("SUPPORT_REQUEST_COMMENT_ADDED", record, "Staff comment added.")
        db.session.commit()
        flash("Comment added.", "success")
    return redirect(url_for("support_requests.detail", request_id=record.id))


@support_requests_bp.route("/<int:request_id>/status", methods=["POST"])
@login_required
@require_permission("support_requests.change_status")
def change_status(request_id):
    """Require a reason and preserve each status transition in history."""
    record = _visible_request(request_id)
    if get_role_name(current_user.id) == "Staff" and record.assigned_staff_id != current_user.id:
        abort(404)
    new_status = request.form.get("status", "")
    comment = request.form.get("comment", "").strip()
    if new_status not in REQUEST_STATUSES or new_status == record.status or not 3 <= len(comment) <= 1000:
        flash("Choose a different valid status and explain the change.", "error")
        return redirect(url_for("support_requests.detail", request_id=record.id))
    previous = record.status
    record.status = new_status
    # The case update, transition record and audit event commit together so a
    # successful status change always has its required explanation and history.
    db.session.add(SupportRequestStatusHistory(
        support_request_id=record.id,
        actor_user_id=current_user.id,
        previous_status=previous,
        new_status=new_status,
        comment=comment,
    ))
    _audit("SUPPORT_REQUEST_STATUS_CHANGED", record, f"Status changed from {previous} to {new_status}.")
    db.session.commit()
    flash("Request status updated.", "success")
    return redirect(url_for("support_requests.detail", request_id=record.id))


@support_requests_bp.route("/<int:request_id>/assign", methods=["POST"])
@login_required
@require_permission("support_requests.assign")
def assign_request(request_id):
    """Assign only to an active account carrying the fixed Staff role."""
    record = _visible_request(request_id)
    raw_staff_id = request.form.get("staff_user_id", "").strip()
    try:
        staff_id = int(raw_staff_id)
    except ValueError:
        abort(400)
    staff_role_id = db.session.scalar(select(Role.id).where(Role.name == "Staff"))
    staff = db.session.scalar(
        select(User).join(UserRole, UserRole.user_id == User.id)
        .where(User.id == staff_id, UserRole.role_id == staff_role_id, User.status == "ACTIVE")
    )
    if staff is None:
        abort(400)
    record.assigned_staff_id = staff.id
    _audit("SUPPORT_REQUEST_ASSIGNED", record, "Request assigned to active Staff account.")
    db.session.commit()
    flash("Request assigned.", "success")
    return redirect(url_for("support_requests.detail", request_id=record.id))
