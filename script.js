
// Get HTML elements

const passwordInput = document.getElementById("password");

const lengthInput = document.getElementById("passwordLength");

const generatedInput =
    document.getElementById("generatedPassword");


// Analyze password while typing

passwordInput.addEventListener("input", analyzePassword);


// Update password length display

lengthInput.addEventListener("input", function() {

    document.getElementById("lengthValue").textContent =
        lengthInput.value;

});


// Detect common password patterns

function hasCommonPattern(password) {

    return /password|1234|4321|qwerty|admin|abcd|letmein|welcome|iloveyou|(.)\1{3}/i
        .test(password);

}


// Update individual security check

function updateCheck(id, passed, empty) {

    const element = document.getElementById(id);

    element.className = empty ? "" :
        passed ? "pass" : "fail";

}


// Analyze password strength

function analyzePassword() {

    let password = passwordInput.value;

    let checks = {

        lengthCheck: password.length >= 16,

        upperCheck: /[A-Z]/.test(password),

        lowerCheck: /[a-z]/.test(password),

        numberCheck: /[0-9]/.test(password),

        symbolCheck: /[^A-Za-z0-9\s]/.test(password),

        patternCheck:
            password.length > 0 &&
            !hasCommonPattern(password)

    };

    let score = 0;

    for (let key in checks) {

        updateCheck(key, checks[key], !password);

        if (checks[key]) {
            score++;
        }

    }

    let strength = "Weak";
    let color = "#f87171";

    if (!password) {

        strength = "Not entered";
        color = "#64748b";

    } else if (
        password.length < 8 ||
        hasCommonPattern(password)
    ) {

        strength = "Weak";

    } else if (score === 6) {

        strength = "Meets all checks";
        color = "#34d399";

    } else if (score >= 4) {

        strength = "Moderate";
        color = "#fbbf24";

    }

    document.getElementById("strengthText").textContent =
        strength;

    document.getElementById("strengthText").style.color =
        color;

    document.getElementById("strengthBar").style.width =
        (score / 6 * 100) + "%";

    document.getElementById("strengthBar").style.background =
        color;

    document.getElementById("charCount").textContent =
        password.length;

    document.getElementById("score").textContent =
        score + "/6";

    showRecommendations(password, checks);

}


// Display security recommendations

function showRecommendations(password, checks) {

    let tips = [];

    if (!password) {

        tips.push("Enter a sample password to begin.");

    } else {

        if (!checks.lengthCheck) {
            tips.push("Use at least 16 characters.");
        }

        if (!checks.upperCheck) {
            tips.push("Consider adding uppercase letters.");
        }

        if (!checks.lowerCheck) {
            tips.push("Consider adding lowercase letters.");
        }

        if (!checks.numberCheck) {
            tips.push("Consider adding numbers.");
        }

        if (!checks.symbolCheck) {
            tips.push("Consider adding special characters.");
        }

        if (!checks.patternCheck) {
            tips.push("Avoid common words and predictable patterns.");
        }

        if (tips.length === 0) {
            tips.push("Your password meets all basic checks.");
        }

        tips.push("Never reuse passwords across accounts.");

        tips.push("Use a password manager and enable MFA.");

    }

    const list = document.getElementById("recommendations");

    list.innerHTML = "";

    tips.forEach(function(tip) {

        const li = document.createElement("li");

        li.textContent = tip;

        list.appendChild(li);

    });

}


// Show or hide password

function togglePassword() {

    const button = document.getElementById("toggleBtn");

    if (passwordInput.type === "password") {

        passwordInput.type = "text";
        button.textContent = "Hide";

    } else {

        passwordInput.type = "password";
        button.textContent = "Show";

    }

}


// Clear entered password

function clearPassword() {

    passwordInput.value = "";

    passwordInput.type = "password";

    document.getElementById("toggleBtn").textContent =
        "Show";

    analyzePassword();

}


// Generate an unbiased random integer

function secureRandom(max) {

    const values = new Uint32Array(1);

    const limit =
        Math.floor(4294967296 / max) * max;

    do {

        crypto.getRandomValues(values);

    } while (values[0] >= limit);

    return values[0] % max;

}


// Generate secure random password

function generatePassword() {

    let length = Number(lengthInput.value);

    let groups = [];

    const upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";

    const lower = "abcdefghijklmnopqrstuvwxyz";

    const numbers = "0123456789";

    const symbols = "!@#$%^&*()-_=+[]{};:,.?";

    if (document.getElementById("uppercase").checked) {
        groups.push(upper);
    }

    if (document.getElementById("lowercase").checked) {
        groups.push(lower);
    }

    if (document.getElementById("numbers").checked) {
        groups.push(numbers);
    }

    if (document.getElementById("symbols").checked) {
        groups.push(symbols);
    }

    if (groups.length === 0) {

        generatedInput.value = "";

        document.getElementById("entropy").textContent =
            "--";

        showMessage("Select at least one character type.");

        return;

    }

    if (!window.crypto || !crypto.getRandomValues) {

        showMessage("Secure random generation is unavailable.");

        return;

    }

    let characters = groups.join("");

    let password;

    // Repeat until every selected group is represented

    do {

        password = "";

        for (let i = 0; i < length; i++) {

            password += characters[
                secureRandom(characters.length)
            ];

        }

    } while (!groups.every(function(group) {

        return [...password].some(function(character) {

            return group.includes(character);

        });

    }));

    generatedInput.value = password;


    // Count valid passwords using inclusion-exclusion

    let validCount = 0;

    for (let mask = 0; mask < (1 << groups.length); mask++) {

        let poolSize = characters.length;

        let removed = 0;

        for (let j = 0; j < groups.length; j++) {

            if (mask & (1 << j)) {

                poolSize -= groups[j].length;

                removed++;

            }

        }

        validCount +=
            (removed % 2 === 0 ? 1 : -1) *
            Math.pow(poolSize, length);

    }

    let entropy = Math.log2(validCount);

    document.getElementById("entropy").textContent =
        entropy.toFixed(1) + " bits";

    showMessage("Password generated successfully.");

}


// Copy generated password

async function copyPassword() {

    let password = generatedInput.value;

    if (!password) {

        showMessage("Generate a password first.");

        return;

    }

    try {

        await navigator.clipboard.writeText(password);

        showMessage("Password copied to clipboard.");

    } catch (error) {

        generatedInput.select();

        showMessage("Press Ctrl+C or Command+C to copy.");

    }

}


// Analyze generated password

function analyzeGenerated() {

    if (!generatedInput.value) {

        showMessage("Generate a password first.");

        return;

    }

    passwordInput.value = generatedInput.value;

    passwordInput.type = "password";

    document.getElementById("toggleBtn").textContent =
        "Show";

    analyzePassword();

    showMessage("Generated password sent to analyzer.");

}


// Display status message

function showMessage(message) {

    document.getElementById("message").textContent =
        message;

}


// Initialize password analyzer

analyzePassword();
