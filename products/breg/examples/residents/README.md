# Notify after a move

Check this synthetic register with `bregctl check products/breg/examples/residents`.
Run `bregctl hook sample products/breg/examples/residents --event address_changed`
to inspect the versioned payload.

The counter clerk can create a resident, read the current record and correct
the street with a conditional patch. Only an actual change to the street
queues a notice. Bind `change-notices` to an authorised receiver under a
restricted delivery ceiling. The receiver has no registry access profile.
Forward only the event ID and opaque subject reference. The envelope's
record ID stays with the trusted event consumer.
