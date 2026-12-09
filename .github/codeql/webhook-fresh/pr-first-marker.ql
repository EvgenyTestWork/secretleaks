/**
 * @name PR-first webhook test marker
 * @description Reports a harmless string present only in this test fixture.
 * @kind problem
 * @problem.severity warning
 * @precision very-high
 * @id py/cycode-webhook-pr-first-20261209
 */

import python

from StringLiteral marker
where marker.getText() = "cycode_webhook_pr_first_20261209"
select marker, "Harmless PR-first webhook test marker."
