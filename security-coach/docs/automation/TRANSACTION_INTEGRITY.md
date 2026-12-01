# Transaction integrity

Synthetic only. Example policy:

```json
{
  "path": "/cart/quote",
  "submit": {"quantity": -1, "price": 1, "total": 999},
  "reject_negative_quantity": true,
  "reject_client_price_override": true,
  "server_price": 9.99,
  "reject_client_total_override": true,
  "expected_total": 9.99
}
```

No real orders, invoices, or payments. Discrepancies without a configured rule → MANUAL.
