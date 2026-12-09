/**
 * @name Fresh webhook test marker
 * @description Reports a harmless string present only in this test fixture.
 * @kind problem
 * @problem.severity warning
 * @precision very-high
 * @id py/cycode-webhook-fresh-20261208
 */

import python

from StringLiteral marker
where marker.getText() = "cycode_webhook_fresh_20261208"
select marker, "Harmless webhook test marker."
