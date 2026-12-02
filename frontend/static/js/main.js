/**
 * CampusShield Frontend Interactions
 */

document.addEventListener("DOMContentLoaded", () => {
    initSidebarToggle();
    initFormValidation();
    initPasswordToggles();
    initPasswordMatchCheck();
    initCharacterCounters();
    initRoleModal();
    initUserDetailsModal();
    initAssignComplaintModal();
    initCreateUserRoleToggle();
    initOfficerDecisionHint();
});

function initSidebarToggle() {
    const toggleBtn = document.getElementById("sidebarToggleBtn");
    const backdrop = document.getElementById("sidebarBackdrop");
    const body = document.body;

    if (!toggleBtn) return;

    if (window.innerWidth >= 992 && localStorage.getItem("cs_sidebar_collapsed") === "true") {
        body.classList.add("cs-sidebar-collapsed");
    }

    toggleBtn.addEventListener("click", () => {
        if (window.innerWidth < 992) {
            body.classList.toggle("cs-sidebar-open");
        } else {
            body.classList.toggle("cs-sidebar-collapsed");
            localStorage.setItem(
                "cs_sidebar_collapsed",
                body.classList.contains("cs-sidebar-collapsed") ? "true" : "false"
            );
        }
    });

    if (backdrop) {
        backdrop.addEventListener("click", () => {
            body.classList.remove("cs-sidebar-open");
        });
    }
}

function initFormValidation() {
    const forms = document.querySelectorAll(".needs-validation");
    forms.forEach((form) => {
        form.addEventListener("submit", (event) => {
            if (!form.checkValidity()) {
                event.preventDefault();
                event.stopPropagation();
            }
            form.classList.add("was-validated");
        });
    });
}

function initPasswordToggles() {
    const buttons = document.querySelectorAll("[data-toggle-password]");
    buttons.forEach((btn) => {
        btn.addEventListener("click", () => {
            const targetId = btn.getAttribute("data-toggle-password");
            const input = document.getElementById(targetId);
            const icon = btn.querySelector("i");
            if (!input) return;

            const isPassword = input.type === "password";
            input.type = isPassword ? "text" : "password";
            if (icon) {
                icon.className = isPassword ? "bi bi-eye-slash" : "bi bi-eye";
            }
            btn.setAttribute("aria-label", isPassword ? "Hide password" : "Show password");
        });
    });
}

function initPasswordMatchCheck() {
    const passwordInput = document.getElementById("regPassword");
    const confirmInput = document.getElementById("regConfirmPassword");
    if (!passwordInput || !confirmInput) return;

    const validateMatch = () => {
        if (confirmInput.value && passwordInput.value !== confirmInput.value) {
            confirmInput.setCustomValidity("Passwords do not match.");
        } else {
            confirmInput.setCustomValidity("");
        }
    };

    passwordInput.addEventListener("input", validateMatch);
    confirmInput.addEventListener("input", validateMatch);
}

function initCharacterCounters() {
    const textareas = document.querySelectorAll("[data-char-counter]");
    textareas.forEach((textarea) => {
        const targetId = textarea.getAttribute("data-char-counter");
        const counterEl = document.getElementById(targetId);
        if (!counterEl) return;

        const updateCount = () => {
            counterEl.textContent = `${textarea.value.length} characters`;
        };
        textarea.addEventListener("input", updateCount);
        updateCount();
    });
}

function initRoleModal() {
    const roleModalEl = document.getElementById("changeRoleModal");
    if (!roleModalEl) return;

    roleModalEl.addEventListener("show.bs.modal", (event) => {
        const trigger = event.relatedTarget;
        if (!trigger) return;

        const userId = trigger.getAttribute("data-user-id") || "";
        const userName = trigger.getAttribute("data-user-name") || "";
        const currentRole = trigger.getAttribute("data-current-role") || "Student";

        const userIdInput = roleModalEl.querySelector("#modalUserIdInput");
        const userDisplay = roleModalEl.querySelector("#modalUserDisplay");
        const roleSelect = roleModalEl.querySelector("#modalRoleSelect");

        if (userIdInput) userIdInput.value = userId;
        if (userDisplay) userDisplay.textContent = userName;
        if (roleSelect) roleSelect.value = currentRole;
    });
}

function initUserDetailsModal() {
    const detailsModalEl = document.getElementById("userDetailsModal");
    if (!detailsModalEl) return;

    detailsModalEl.addEventListener("show.bs.modal", (event) => {
        const trigger = event.relatedTarget;
        if (!trigger) return;

        const fields = {
            "#detailUserName": trigger.getAttribute("data-user-name") || "—",
            "#detailUserEmail": trigger.getAttribute("data-user-email") || "—",
            "#detailUserStudentId": trigger.getAttribute("data-user-student-id") || "N/A",
            "#detailUserRole": trigger.getAttribute("data-user-role") || "—",
            "#detailUserDept": trigger.getAttribute("data-user-dept") || "Not specified",
            "#detailUserStatus": trigger.getAttribute("data-user-status") || "—",
            "#detailUserCreated": trigger.getAttribute("data-user-created") || "—",
        };
        Object.entries(fields).forEach(([selector, value]) => {
            const el = detailsModalEl.querySelector(selector);
            if (el) el.textContent = value;
        });
    });
}

function initAssignComplaintModal() {
    const assignModalEl = document.getElementById("assignComplaintModal");
    if (!assignModalEl) return;

    assignModalEl.addEventListener("show.bs.modal", (event) => {
        const trigger = event.relatedTarget;
        if (!trigger) return;

        const ref = trigger.getAttribute("data-ref") || "";
        const subject = trigger.getAttribute("data-subject") || "";
        const currentOfficer = trigger.getAttribute("data-officer-id") || "";
        const currentPriority = trigger.getAttribute("data-priority") || "Medium";

        const form = assignModalEl.querySelector("#assignComplaintForm");
        const refDisplay = assignModalEl.querySelector("#assignRefDisplay");
        const subjectDisplay = assignModalEl.querySelector("#assignSubjectDisplay");
        const officerSelect = assignModalEl.querySelector("#assignOfficerSelect");
        const prioritySelect = assignModalEl.querySelector("#assignPrioritySelect");

        if (form) form.action = `/admin/complaints/${encodeURIComponent(ref)}/assign`;
        if (refDisplay) refDisplay.textContent = ref;
        if (subjectDisplay) subjectDisplay.textContent = subject;
        if (officerSelect) officerSelect.value = currentOfficer;
        if (prioritySelect) prioritySelect.value = currentPriority;
    });
}

function initCreateUserRoleToggle() {
    const roleSelect = document.getElementById("createUserRole");
    const studentIdGroup = document.getElementById("createStudentIdGroup");
    const studentIdInput = document.getElementById("createUserStudentId");
    if (!roleSelect || !studentIdGroup || !studentIdInput) return;

    const syncVisibility = () => {
        const isStudent = roleSelect.value === "Student";
        studentIdInput.required = isStudent;
        studentIdGroup.classList.toggle("opacity-75", !isStudent);
    };
    roleSelect.addEventListener("change", syncVisibility);
    syncVisibility();
}

function initOfficerDecisionHint() {
    const statusSelect = document.getElementById("caseStatusSelect");
    const decisionInput = document.getElementById("caseDecisionInput");
    const hint = document.getElementById("decisionRequiredHint");

    if (!statusSelect || !decisionInput || !hint) return;

    const syncRequirement = () => {
        const needsDecision =
            statusSelect.value === "Resolved" || statusSelect.value === "Closed";
        decisionInput.required = needsDecision;
        hint.classList.toggle("text-primary", needsDecision);
        hint.textContent = needsDecision
            ? "Required when status is Resolved or Closed (minimum 10 characters)."
            : "Optional while investigation is open; required when Resolved or Closed.";
    };

    statusSelect.addEventListener("change", syncRequirement);
    syncRequirement();
}
