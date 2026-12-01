// INSECURE — do not use in production
function render(user) {
  document.getElementById("out").innerHTML = user.bio;
  eval(user.code);
}
