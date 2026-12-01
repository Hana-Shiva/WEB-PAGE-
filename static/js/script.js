// Select the login form
const loginForm = document.querySelector(".login-container form");

// Check whether the login form exists
if (loginForm) {

    loginForm.addEventListener("submit", function () {

        const username = document.querySelector(
            'input[name="username"]'
        ).value.trim();

        const password = document.querySelector(
            'input[name="password"]'
        ).value;

        if (username === "" || password === "") {
            alert("Please enter username and password.");
        }

    });

}