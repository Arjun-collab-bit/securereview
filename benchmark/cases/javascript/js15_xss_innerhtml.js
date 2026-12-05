function showWelcome() {
  const params = new URLSearchParams(location.search);
  const name = params.get("name") || "guest";
  document.getElementById("welcome").innerHTML = "Welcome, " + name; // EXPECT: CWE-79
}

document.addEventListener("DOMContentLoaded", showWelcome);
