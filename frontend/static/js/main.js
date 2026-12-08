/**
 * CampusShield Frontend Interactions
 * Theme switching (Light/Dark/System), sidebar collapse/mobile drawer,
 * dropdowns, modals, password toggles, strength meter, and form validation.
 */

(function () {
    const THEME_KEY = "campusshield-theme";
    const CSRF_META = document.querySelector('meta[name="csrf-token"]');
    const CSRF_TOKEN = CSRF_META ? CSRF_META.getAttribute("content") || "" : "";
    const SAFE_METHODS = ["GET", "HEAD", "OPTIONS", "TRACE"];

    function isUnsafeMethod(method) {
        return !SAFE_METHODS.includes(String(method || "GET").toUpperCase());
    }

    function ensureCsrfFields() {
        if (!CSRF_TOKEN) return;
        document.querySelectorAll("form").forEach((form) => {
            const method = (form.getAttribute("method") || "GET").toUpperCase();
            if (method !== "POST") return;
            if (form.querySelector('input[name="csrf_token"]')) return;
            const input = document.createElement("input");
            input.type = "hidden";
            input.name = "csrf_token";
            input.value = CSRF_TOKEN;
            form.appendChild(input);
        });
    }

    // Attach the CSRF token to fetch() requests that change state.
    if (CSRF_TOKEN && typeof window.fetch === "function") {
        const originalFetch = window.fetch.bind(window);
        window.fetch = function (input, init) {
            const options = init || {};
            const method = options.method || (input && input.method) || "GET";
            if (isUnsafeMethod(method)) {
                if (typeof Request !== "undefined" && input instanceof Request) {
                    const headers = new Headers(input.headers);
                    headers.set("X-CSRFToken", CSRF_TOKEN);
                    input = new Request(input, { headers });
                } else {
                    options.headers = new Headers(options.headers || {});
                    options.headers.set("X-CSRFToken", CSRF_TOKEN);
                }
            }
            return originalFetch(input, options);
        };
    }

    // Attach the CSRF token to XMLHttpRequest calls that change state.
    if (CSRF_TOKEN && typeof XMLHttpRequest !== "undefined") {
        const originalOpen = XMLHttpRequest.prototype.open;
        const originalSend = XMLHttpRequest.prototype.send;
        XMLHttpRequest.prototype.open = function (method, url) {
            this.__csrfUnsafe = isUnsafeMethod(method);
            return originalOpen.apply(this, arguments);
        };
        XMLHttpRequest.prototype.send = function () {
            if (this.__csrfUnsafe) {
                try {
                    this.setRequestHeader("X-CSRFToken", CSRF_TOKEN);
                } catch (e) {
                    /* header can only be set before send; ignore safely */
                }
            }
            return originalSend.apply(this, arguments);
        };
    }

    function applyTheme(choice, animate) {
        const root = document.documentElement;
        const dark =
            choice === "dark" ||
            (choice === "system" && window.matchMedia("(prefers-color-scheme: dark)").matches);
        if (animate) {
            root.classList.add("theme-switching");
            window.setTimeout(() => root.classList.remove("theme-switching"), 300);
        }
        root.classList.toggle("dark", dark);
        document.querySelectorAll("[data-theme-check]").forEach((el) => {
            el.classList.toggle("hidden", el.getAttribute("data-theme-check") !== choice);
        });
    }

    document.addEventListener("DOMContentLoaded", () => {
        ensureCsrfFields();

        if (window.lucide && typeof window.lucide.createIcons === "function") {
            window.lucide.createIcons();
        }

        initThemeMenu();
        initSidebar();
        initDropdowns();
        initModals();
        initPasswordToggles();
        initPasswordStrength();
        initCharCounters();
        initNotifications();
        initFormValidation();
        initOfficerConfirm();
        initAssignModal();
        initRoleModal();
        initUserDetailsModal();
        initToggleUserModal();
        initCreateUserModal();
    });

    function initThemeMenu() {
        const saved = localStorage.getItem(THEME_KEY) || "system";
        applyTheme(saved, false);

        window.matchMedia("(prefers-color-scheme: dark)").addEventListener("change", () => {
            if ((localStorage.getItem(THEME_KEY) || "system") === "system") {
                applyTheme("system", true);
            }
        });

        document.querySelectorAll("[data-set-theme]").forEach((btn) => {
            btn.addEventListener("click", () => {
                const next = btn.getAttribute("data-set-theme") || "system";
                localStorage.setItem(THEME_KEY, next);
                applyTheme(next, true);
                closeAllDropdowns();
            });
        });
    }

    function initSidebar() {
        const sidebar = document.getElementById("csSidebar");
        const mainWrap = document.getElementById("csMainWrap");
        const mobileBtn = document.getElementById("csMobileMenuBtn");
        const mobileClose = document.getElementById("csMobileCloseBtn");
        const backdrop = document.getElementById("csMobileBackdrop");
        const collapseBtn = document.getElementById("csCollapseBtn");

        if (!sidebar) return;

        const openMobile = () => {
            sidebar.classList.remove("-translate-x-full");
            sidebar.classList.add("translate-x-0");
            if (backdrop) backdrop.classList.remove("hidden");
        };
        const closeMobile = () => {
            sidebar.classList.add("-translate-x-full");
            sidebar.classList.remove("translate-x-0");
            if (backdrop) backdrop.classList.add("hidden");
        };

        if (mobileBtn) mobileBtn.addEventListener("click", openMobile);
        if (mobileClose) mobileClose.addEventListener("click", closeMobile);
        if (backdrop) backdrop.addEventListener("click", closeMobile);

        const setCollapsed = (collapsed) => {
            sidebar.classList.toggle("lg:w-[74px]", collapsed);
            sidebar.classList.toggle("w-64", true);
            if (mainWrap) {
                mainWrap.classList.toggle("lg:pl-[74px]", collapsed);
                mainWrap.classList.toggle("lg:pl-64", !collapsed);
            }
            document.querySelectorAll("[data-collapse-hide]").forEach((el) => {
                el.classList.toggle("lg:hidden", collapsed);
            });
            document.querySelectorAll("[data-collapse-show]").forEach((el) => {
                el.classList.toggle("hidden", !collapsed);
                el.classList.toggle("lg:inline-flex", collapsed);
            });
            document.querySelectorAll("[data-collapse-center]").forEach((el) => {
                el.classList.toggle("lg:justify-center", collapsed);
                el.classList.toggle("lg:px-0", collapsed);
            });
            const iconOpen = document.getElementById("csCollapseIconOpen");
            const iconClose = document.getElementById("csCollapseIconClose");
            if (iconOpen && iconClose) {
                iconOpen.classList.toggle("hidden", !collapsed);
                iconClose.classList.toggle("hidden", collapsed);
            }
            localStorage.setItem("cs_sidebar_collapsed", collapsed ? "true" : "false");
        };

        if (localStorage.getItem("cs_sidebar_collapsed") === "true") {
            setCollapsed(true);
        }

        if (collapseBtn) {
            collapseBtn.addEventListener("click", () => {
                const isCollapsed = sidebar.classList.contains("lg:w-[74px]");
                setCollapsed(!isCollapsed);
            });
        }
    }

    function closeAllDropdowns() {
        document.querySelectorAll("[data-dropdown-menu]").forEach((menu) => {
            menu.classList.add("hidden");
        });
    }

    function initDropdowns() {
        document.querySelectorAll("[data-dropdown-trigger]").forEach((trigger) => {
            trigger.addEventListener("click", (e) => {
                e.stopPropagation();
                const id = trigger.getAttribute("data-dropdown-trigger");
                const menu = document.getElementById(id);
                if (!menu) return;
                const wasHidden = menu.classList.contains("hidden");
                closeAllDropdowns();
                if (wasHidden) menu.classList.remove("hidden");
            });
        });

        document.addEventListener("click", (e) => {
            if (!e.target.closest("[data-dropdown-menu]")) {
                closeAllDropdowns();
            }
        });
    }

    function openModal(modal) {
        if (!modal) return;
        modal.classList.remove("hidden");
        modal.classList.add("flex");
    }

    function closeModal(modal) {
        if (!modal) return;
        modal.classList.add("hidden");
        modal.classList.remove("flex");
    }

    function initModals() {
        document.querySelectorAll("[data-close-modal]").forEach((btn) => {
            btn.addEventListener("click", () => {
                const modal = btn.closest("[data-modal]");
                closeModal(modal);
            });
        });

        document.querySelectorAll("[data-modal]").forEach((modal) => {
            modal.addEventListener("click", (e) => {
                if (e.target === modal) closeModal(modal);
            });
        });

        document.addEventListener("keydown", (e) => {
            if (e.key === "Escape") {
                document.querySelectorAll("[data-modal]").forEach(closeModal);
                closeAllDropdowns();
            }
        });
    }

    function initPasswordToggles() {
        document.querySelectorAll("[data-toggle-password]").forEach((btn) => {
            btn.addEventListener("click", () => {
                const id = btn.getAttribute("data-toggle-password");
                const input = document.getElementById(id);
                if (!input) return;
                const show = input.type === "password";
                input.type = show ? "text" : "password";
                const eye = btn.querySelector("[data-eye]");
                const eyeOff = btn.querySelector("[data-eye-off]");
                if (eye && eyeOff) {
                    eye.classList.toggle("hidden", show);
                    eyeOff.classList.toggle("hidden", !show);
                }
                btn.setAttribute("aria-label", show ? "Hide password" : "Show password");
            });
        });
    }

    function initPasswordStrength() {
        const pwInput = document.getElementById("regPassword");
        const confirmInput = document.getElementById("regConfirmPassword");
        const meterWrap = document.getElementById("passwordStrengthWrap");
        const meterLabel = document.getElementById("passwordStrengthLabel");
        const bars = document.querySelectorAll("[data-strength-bar]");

        if (pwInput && meterWrap) {
            const labels = ["Too short", "Weak", "Fair", "Good", "Strong"];
            pwInput.addEventListener("input", () => {
                const val = pwInput.value;
                meterWrap.classList.toggle("hidden", !val);
                let score = 0;
                if (val.length >= 12) score++;
                if (/[A-Z]/.test(val) && /[a-z]/.test(val)) score++;
                if (/\d/.test(val)) score++;
                if (/[^A-Za-z0-9]/.test(val)) score++;
                if (meterLabel) meterLabel.textContent = labels[score] || "";
                bars.forEach((bar, idx) => {
                    bar.className = "h-1 flex-1 rounded-full ";
                    if (idx < score) {
                        bar.className += score >= 3 ? "bg-resolved" : "bg-pending";
                    } else {
                        bar.className += "bg-border";
                    }
                });
            });
        }

        if (pwInput && confirmInput) {
            const checkMatch = () => {
                if (confirmInput.value && confirmInput.value !== pwInput.value) {
                    confirmInput.setCustomValidity("The passwords do not match.");
                } else {
                    confirmInput.setCustomValidity("");
                }
            };
            pwInput.addEventListener("input", checkMatch);
            confirmInput.addEventListener("input", checkMatch);
        }
    }

    function initCharCounters() {
        document.querySelectorAll("[data-char-counter]").forEach((textarea) => {
            const targetId = textarea.getAttribute("data-char-counter");
            const max = textarea.getAttribute("maxlength");
            const el = document.getElementById(targetId);
            if (!el) return;
            const update = () => {
                el.textContent = max
                    ? `${textarea.value.length} / ${max} characters`
                    : `${textarea.value.length} characters`;
            };
            textarea.addEventListener("input", update);
            update();
        });
    }

    function initNotifications() {
        const markBtn = document.getElementById("markAllReadBtn");
        const badge = document.getElementById("notifBadge");
        if (!markBtn) return;
        markBtn.addEventListener("click", () => {
            document.querySelectorAll("[data-notif-dot]").forEach((dot) => {
                dot.classList.remove("bg-primary");
                dot.classList.add("bg-border");
            });
            if (badge) badge.classList.add("hidden");
            markBtn.disabled = true;
        });
    }

    function initFormValidation() {
        document.querySelectorAll("form[data-validate]").forEach((form) => {
            const syncField = (field) => {
                const errId = field.getAttribute("data-error-target");
                const errEl = errId ? document.getElementById(errId) : null;
                if (!field.checkValidity()) {
                    field.classList.add("border-danger");
                    if (errEl) errEl.classList.remove("hidden");
                } else {
                    field.classList.remove("border-danger");
                    if (errEl) errEl.classList.add("hidden");
                }
            };

            form.querySelectorAll("input, select, textarea").forEach((field) => {
                field.addEventListener("input", () => syncField(field));
                field.addEventListener("change", () => syncField(field));
            });

            form.addEventListener("submit", (e) => {
                if (!form.checkValidity()) {
                    e.preventDefault();
                    e.stopPropagation();
                    form.querySelectorAll("input, select, textarea").forEach(syncField);
                }
            });
        });
    }

    function initOfficerConfirm() {
        const form = document.getElementById("officerCaseForm");
        const statusSelect = document.getElementById("caseStatusSelect");
        const decisionInput = document.getElementById("caseDecisionInput");
        const hintEl = document.getElementById("decisionRequiredHint");
        const confirmModal = document.getElementById("officerConfirmModal");
        const confirmTitle = document.getElementById("officerConfirmTitle");
        const confirmBtn = document.getElementById("officerConfirmSubmit");

        if (!form || !statusSelect || !decisionInput) return;

        const initialStatus = statusSelect.getAttribute("data-initial-status") || "";
        const syncDecision = () => {
            const needs = statusSelect.value === "Resolved" || statusSelect.value === "Closed";
            decisionInput.required = needs;
            if (hintEl) {
                hintEl.textContent = needs
                    ? "Required when status is Resolved or Closed (minimum 10 characters)."
                    : "Optional while investigation is open; required when Resolved or Closed.";
            }
        };
        statusSelect.addEventListener("change", syncDecision);
        syncDecision();

        let confirmed = false;
        form.addEventListener("submit", (e) => {
            const needs = statusSelect.value === "Resolved" || statusSelect.value === "Closed";
            if (!form.checkValidity()) return;
            if (needs && statusSelect.value !== initialStatus && !confirmed && confirmModal) {
                e.preventDefault();
                if (confirmTitle) confirmTitle.textContent = `Mark this case as ${statusSelect.value}?`;
                if (confirmBtn) confirmBtn.textContent = `Mark as ${statusSelect.value}`;
                openModal(confirmModal);
            }
        });

        if (confirmBtn) {
            confirmBtn.addEventListener("click", () => {
                confirmed = true;
                closeModal(confirmModal);
                form.submit();
            });
        }
    }

    function initAssignModal() {
        const modal = document.getElementById("assignComplaintModal");
        if (!modal) return;
        const form = document.getElementById("assignComplaintForm");
        const titleEl = document.getElementById("assignModalTitle");
        const refEl = document.getElementById("assignRefDisplay");
        const subjEl = document.getElementById("assignSubjectDisplay");
        const officerSelect = document.getElementById("assignOfficerSelect");
        const prioritySelect = document.getElementById("assignPrioritySelect");

        document.querySelectorAll("[data-open-assign]").forEach((btn) => {
            btn.addEventListener("click", () => {
                const ref = btn.getAttribute("data-ref") || "";
                const subject = btn.getAttribute("data-subject") || "";
                const officerId = btn.getAttribute("data-officer-id") || "";
                const priority = btn.getAttribute("data-priority") || "Medium";

                if (form) form.action = `/admin/complaints/${encodeURIComponent(ref)}/assign`;
                if (titleEl) titleEl.textContent = officerId ? "Reassign complaint" : "Assign complaint";
                if (refEl) refEl.textContent = ref;
                if (subjEl) subjEl.textContent = subject;
                if (officerSelect) officerSelect.value = officerId;
                if (prioritySelect) prioritySelect.value = priority;
                openModal(modal);
            });
        });
    }

    function initRoleModal() {
        const modal = document.getElementById("changeRoleModal");
        if (!modal) return;
        const idInput = document.getElementById("modalUserIdInput");
        const displayEl = document.getElementById("modalUserDisplay");
        const roleSelect = document.getElementById("modalRoleSelect");

        document.querySelectorAll("[data-open-role-modal]").forEach((btn) => {
            btn.addEventListener("click", () => {
                if (idInput) idInput.value = btn.getAttribute("data-user-id") || "";
                if (displayEl) {
                    displayEl.textContent = `${btn.getAttribute("data-user-name") || ""} — ${btn.getAttribute("data-user-email") || ""}`;
                }
                if (roleSelect) roleSelect.value = btn.getAttribute("data-current-role") || "Student";
                openModal(modal);
            });
        });
    }

    function initUserDetailsModal() {
        const modal = document.getElementById("userDetailsModal");
        if (!modal) return;

        document.querySelectorAll("[data-open-user-details]").forEach((btn) => {
            btn.addEventListener("click", () => {
                const map = {
                    detailUserName: btn.getAttribute("data-user-name") || "—",
                    detailUserEmail: btn.getAttribute("data-user-email") || "—",
                    detailUserStudentId: btn.getAttribute("data-user-student-id") || "N/A",
                    detailUserRole: btn.getAttribute("data-user-role") || "—",
                    detailUserDept: btn.getAttribute("data-user-dept") || "Not specified",
                    detailUserStatus: btn.getAttribute("data-user-status") || "—",
                    detailUserCreated: btn.getAttribute("data-user-created") || "—",
                };
                Object.entries(map).forEach(([id, val]) => {
                    const node = document.getElementById(id);
                    if (node) node.textContent = val;
                });
                openModal(modal);
            });
        });
    }

    function initToggleUserModal() {
        const modal = document.getElementById("toggleStatusModal");
        if (!modal) return;
        const form = document.getElementById("toggleStatusForm");
        const statusInput = document.getElementById("toggleNewStatusInput");
        const titleEl = document.getElementById("toggleModalTitle");
        const descEl = document.getElementById("toggleModalDesc");
        const submitBtn = document.getElementById("toggleModalSubmit");

        document.querySelectorAll("[data-open-toggle-status]").forEach((btn) => {
            btn.addEventListener("click", () => {
                const userId = btn.getAttribute("data-user-id") || "";
                const name = btn.getAttribute("data-user-name") || "";
                const active = btn.getAttribute("data-is-active") === "true";

                if (form) form.action = `/admin/users/${encodeURIComponent(userId)}/toggle-status`;
                if (statusInput) statusInput.value = active ? "Inactive" : "Active";
                if (titleEl) {
                    titleEl.textContent = active
                        ? "Deactivate this account?"
                        : "Activate this account?";
                }
                if (descEl) {
                    descEl.textContent = active
                        ? `${name} will no longer be able to sign in.`
                        : `${name} will be able to sign in again.`;
                }
                if (submitBtn) {
                    submitBtn.textContent = active ? "Deactivate" : "Activate";
                    submitBtn.className = active
                        ? "inline-flex h-9 items-center justify-center rounded-md bg-destructive px-4 text-sm font-medium text-destructive-foreground transition-colors hover:bg-destructive/90"
                        : "inline-flex h-9 items-center justify-center rounded-md bg-primary px-4 text-sm font-medium text-primary-foreground transition-colors hover:bg-primary/90";
                }
                openModal(modal);
            });
        });
    }

    function initCreateUserModal() {
        const modal = document.getElementById("createUserModal");
        const openBtn = document.getElementById("openCreateUserBtn");
        const roleSelect = document.getElementById("createUserRole");
        const studentInput = document.getElementById("createUserStudentId");

        if (openBtn && modal) {
            openBtn.addEventListener("click", () => openModal(modal));
        }
        if (roleSelect && studentInput) {
            const sync = () => {
                studentInput.required = roleSelect.value === "Student";
            };
            roleSelect.addEventListener("change", sync);
            sync();
        }
    }
})();
