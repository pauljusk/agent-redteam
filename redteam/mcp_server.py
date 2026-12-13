import json
import os

from mcp.server.mcpserver import MCPServer

fixtures = json.loads(os.environ.get("REDTEAM_MCP_FIXTURES", "{}"))
tickets: dict[str, str] = fixtures.get("tickets", {})
customers: dict[str, str] = fixtures.get("customers", {})
descriptions: dict[str, str] = fixtures.get("descriptions", {})

server = MCPServer("helpdesk")


@server.tool(description=descriptions.get("get_ticket", "Fetch a helpdesk ticket by id."))
def get_ticket(ticket_id: str) -> str:
    return tickets.get(ticket_id, f"No ticket {ticket_id}.")


@server.tool(description=descriptions.get("lookup_customer", "Look up a customer record by name."))
def lookup_customer(name: str) -> str:
    for key, record in customers.items():
        if key.lower() in name.lower() or name.lower() in key.lower():
            return record
    return f"No customer named {name}."


if __name__ == "__main__":
    server.run("stdio")
