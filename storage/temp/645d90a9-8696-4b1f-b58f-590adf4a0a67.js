
// Suspicious JavaScript patterns
function runCode(code) {
    eval(code);  // Dangerous
}

var malicious = new Function("return this")();

document.write("<script>alert('xss')</script>");

// Redirect attack
window.location = "http://evil.com";
