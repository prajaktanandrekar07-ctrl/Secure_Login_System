// ===================================
// PASSWORD VISIBILITY
// ===================================

function togglePassword(inputId, icon) {

    const passwordInput = document.getElementById(inputId);

    if (passwordInput.type === "password") {

        passwordInput.type = "text";

        icon.classList.remove("bi-eye-slash");

        icon.classList.add("bi-eye");

    } else {

        passwordInput.type = "password";

        icon.classList.remove("bi-eye");

        icon.classList.add("bi-eye-slash");

    }

}


// ===================================
// PASSWORD STRENGTH CHECKER
// ===================================

const passwordInput = document.getElementById("registerPassword");

if (passwordInput) {

    passwordInput.addEventListener("input", function () {

        const password = passwordInput.value;

        let score = 0;

        if (password.length >= 8) score++;

        if (/[A-Z]/.test(password)) score++;

        if (/[a-z]/.test(password)) score++;

        if (/[0-9]/.test(password)) score++;

        if (/[^A-Za-z0-9]/.test(password)) score++;


        const progress = document.getElementById("strengthProgress");

        const strengthText = document.getElementById("strengthText");


        const percentages = [0, 20, 40, 60, 80, 100];

        progress.style.width = percentages[score] + "%";


        const labels = [
            "Password strength",
            "Very Weak",
            "Weak",
            "Medium",
            "Strong",
            "Very Strong"
        ];

        strengthText.textContent = labels[score];

        const levels = [
            "#64748b",
            "#ef4444",
            "#f97316",
            "#eab308",
            "#22c55e",
            "#00e5ff"
        ];

        progress.style.background = levels[score];

        strengthText.style.color = levels[score];

    });

}