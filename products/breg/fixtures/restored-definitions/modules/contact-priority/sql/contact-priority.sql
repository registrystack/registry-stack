SELECT
  contact.id AS id,
  (contact.priority <= 3 AND contact.kind IN ('office', 'branch')) AS urgent
FROM registry_source.contact AS contact
