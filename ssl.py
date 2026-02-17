import socket
import ssl
from datetime import datetime, timedelta
from pathlib import Path

import typer
from rich import print
from rich.table import Table

app = typer.Typer()


def get_cert_info(host: str, port: int = 443) -> dict:
    context = ssl.create_default_context()
    with socket.create_connection((host, port)) as sock:
        with context.wrap_socket(sock, server_hostname=host) as ssock:
            cert = ssock.getpeercert()
            not_before = datetime.strptime(cert["notBefore"], "%b %d %H:%M:%S %Y %Z")
            not_after = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")
            return {
                "subject": dict(x[0] for x in cert["subject"]),
                "issuer": dict(x[0] for x in cert["issuer"]),
                "not_before": not_before,
                "not_after": not_after,
                "days_left": (not_after - datetime.now()).days
            }


@app.command()
def check(
    host: str,
    port: int = typer.Option(443, "--port", "-p"),
    warn: int = typer.Option(30, "--warn", "-w"),
    details: bool = typer.Option(False, "--details", "-d"),
    json_output: bool = typer.Option(False, "--json", "-j")
):
    """Check SSL certificate."""
    try:
        info = get_cert_info(host, port)
        
        days_left = info["days_left"]
        status = "🔴 Expired" if days_left < 0 else "🟡 Expiring" if days_left < warn else "🟢 Valid"
        
        if json_output:
            import json
            print(json.dumps(info, default=str))
            return
        
        table = Table(title=f"🔒 SSL Certificate: {host}")
        table.add_column("Property", style="cyan")
        table.add_column("Value", style="green")
        
        table.add_row("Status", status)
        table.add_row("Days Left", str(days_left))
        table.add_row("Expires", info["not_after"].strftime("%Y-%m-%d"))
        table.add_row("Issued", info["not_before"].strftime("%Y-%m-%d"))
        
        if details:
            subject = info["subject"].get("commonName", "N/A")
            issuer = info["issuer"].get("commonName", "N/A")
            table.add_row("Subject", subject)
            table.add_row("Issuer", issuer)
        
        print(table)
        
        if days_left < warn:
            print(f"\n[yellow]⚠️  Certificate expires in {days_left} days![/]")
        
    except Exception as e:
        print(f"[red]Error: {e}[/]")


@app.command()
def check_list(file: str, warn: int = 30):
    """Check SSL certificates from list."""
    hosts = Path(file).read_text().strip().split("\n")
    
    table = Table(title="🔒 SSL Certificates")
    table.add_column("Host", style="cyan")
    table.add_column("Status", style="green")
    table.add_column("Days Left", style="yellow")
    table.add_column("Expires", style="dim")
    
    for host in hosts:
        host = host.strip()
        if not host:
            continue
        try:
            info = get_cert_info(host)
            days = info["days_left"]
            status = "🔴" if days < 0 else "🟡" if days < warn else "🟢"
            table.add_row(host, status, str(days), info["not_after"].strftime("%Y-%m-%d"))
        except Exception:
            table.add_row(host, "❌ Error", "-", "-")
    
    print(table)
