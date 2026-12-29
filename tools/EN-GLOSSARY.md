# Canonical ES→EN renames (must match exactly across all files)

## Entity attribute keys (stored in DB attrs JSON and rendered in panels)
- "Nombre" → "Name"
- "Nombre completo" → "Full name"
- "Nombre de usuario" → "Username"
- "Confianza" → "Confidence"
- "Señales" → "Signals"
- "Fuente" → "Source"
- "Descripción" → "Description"
- "Biografía" → "Bio"
- "Fecha" → "Date"
- "Ubicación" → "Location"
- "Teléfono" → "Phone"
- "Correo" / "Correo electrónico" → "Email"
- "Título" → "Title"
- "Seguidores" → "Followers"
- "Siguiendo" → "Following"
- "Publicaciones" → "Posts"
- "Miembros" → "Members"
- "Registrado" / "Creado" → "Registered"
- "Verificado" → "Verified"
- "Sitio" → "Site"
- "Historial" → "History"
- "Pais"/"País" → "Country"

## Verdict values (_verdict field, compared in py and JS)
- "confirmada" → "confirmed"
- "descartada" → "discarded"
- "pendiente" → "pending"

## Edge relationship labels (rel= literals, stored in DB edges)
usuario→user, cuenta→account, cuenta oficial→official account, perfil→profile,
enlaza a→links to, relacionado→related, vinculado→linked, menciona→mentions,
mención→mention, misma foto de perfil→same profile photo,
ubicación declarada→declared location, ubicación del prefijo→prefix location,
lugar de nacimiento→birthplace, subdominio→subdomain, resuelve a→resolves to,
DNS inverso→reverse DNS, registrado en→registered at, redirige a→redirects to,
servidor→server, mismo servidor→same server, nombre de host→hostname,
razón social→legal name, titular (NIC Chile)→registrant (NIC Chile),
cónyuge (InfoProbidad)→spouse (InfoProbidad),
propiedad declarada (InfoProbidad)→declared property (InfoProbidad),
mismo nombre (InfoProbidad)→same name (InfoProbidad),
empresa con su nombre→company by name, posible usuario→possible user,
posible perfil (nombre completo)→possible profile (full name),
aparece en→appears in, publicado en→published at, archivada→archived,
alojada en→hosted at, geolocalizada en→geolocated at,
foto tomada en→photo taken at, tomada en→taken at,
transacción ETH→ETH transaction, miembro de→member of,
invitación de Discord→Discord invite, invitación creada por→invite created by,
institución (ORCID)→institution (ORCID), afiliación académica→academic affiliation,
email en la web→email on web, email en metadatos→email in metadata,
email en ORCID→email on ORCID, RUT en la web→RUT on web,
RUT en documentos→RUT in documents, usuario en metadatos→user in metadata,
empresa en metadatos→company in metadata, visto en (URLScan)→seen in (URLScan),
mencionado en Tor→mentioned on Tor, red→network,
red social en la web→social network on web, web oficial→official web,
histórico→historical, comprometido en→breached at,
autor de documentos→document author, salto Received→Received hop,
remitente→sender, destinatario→recipient, búsqueda inversa→reverse search,
dominio→domain, dominio (Shodan)→domain (Shodan), vínculo→link,
"{} vínculos"→"{} links", web→web, nombre→name

## Free-text conventions (translate contextually, consistent wording)
- Sin resultados → No results; Sin hallazgos → No findings
- Caso no encontrado → Case not found; No encontrado → Not found
- N/D → N/A; todavia → yet
- "objetivo raíz" → "root target"; "Dossier Ejecutivo" → "Executive Dossier"
- Keep proper nouns untranslated: RUT, CUIT, NIT, RFC, NIF, InfoProbidad, NIC Chile,
  ORCID, Discord, Chile region names, service/site names, dataset names.
- Keep identifiers untouched: CSS classes, element ids, dict keys NOT listed above
  (especially _-prefixed internal keys), URLs, regexes, f-string placeholders.
