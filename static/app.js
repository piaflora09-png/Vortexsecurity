document.addEventListener("DOMContentLoaded", () => {
    document.querySelectorAll(".notification").forEach(item => {
        setTimeout(() => {
            item.style.transition = "opacity .4s";
            item.style.opacity = "0";

            setTimeout(() => item.remove(), 400);
        }, 4000);
    });
});
