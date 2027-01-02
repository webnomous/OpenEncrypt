from pathlib import Path

rows = [
    ("Orchard Sample Studio", "Design hours", 3, 4250, "Proof sheets", 2, 450, 0),
    ("North Sample Lab", "Cable sets", 8, 875, "Labels", 10, 150, 500),
    ("Lake Demo Print", "Booklets", 35, 325, "Setup", 1, 1800, 0),
    ("River Sample Works", "Desk stands", 4, 2899, "Storage cases", 5, 640, 1296),
    ("East Demo Supply", "Shipping cartons", 12, 278, "Packing rolls", 3, 1230, 375),
]
folder = Path("Invoices")
folder.mkdir()
for i, (name, a, n, x, b, m, y, discount) in enumerate(rows, 1):
    title = f"DEMO-{i:02d}"
    data = (
        f"FICTIONAL TEST INVOICE     NO PAYMENT DUE\n\n{name}\n{title}\n\n"
        "Description             Quantity   Unit USD   Line USD\n"
        f"{a:<24}{n:8}{x/100:11.2f}{n*x/100:11.2f}\n"
        f"{b:<24}{m:8}{y/100:11.2f}{m*y/100:11.2f}\n\n"
        f"Discount USD    {discount/100:.2f}\n"
        f"Total USD       {(n*x+m*y-discount)/100:.2f}\n"
    )
    (folder / f"{title}.txt").write_bytes(data.encode("ascii"))
