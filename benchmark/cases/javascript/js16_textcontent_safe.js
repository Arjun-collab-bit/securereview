function showWelcome() {
  const params = new URLSearchParams(location.search);
  const name = params.get("name") || "guest";
  document.getElementById("welcome").textContent = "Welcome, " + name;
}

document.addEventListener("DOMContentLoaded", showWelcome);
