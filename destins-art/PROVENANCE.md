# Destins liés — illustrations

Les décors, atlas d’expressions et images importantes sont des créations raster générées avec l’outil intégré de création d’images, à partir des références publiques autorisées. Aucun appel de génération ni clé API n’est nécessaire à l’utilisation du site.

Les 286 illustrations de base sont des compositions natives de décors peints, portraits publics non retouchés et motifs dessinés pour l’événement de la scène. Le script render-compositions.cjs les exporte en WebP à partir de lib/destins/media-model.ts. Les sources de référence et leur provenance sont conservées dans reference-portraits/manifest.json. Les portraits publics ne sont pas reconstitués quand leur source est indisponible ; les formes anciennes incertaines de Sanru et Finn ne sont pas montrées dans les scènes ordinaires.

Les portraits expressifs d’Itsuki, Seika, Yukari et Renji comportent six états réellement dessinés (neutre, sourire, concentration, tristesse, surprise, détermination). Les portraits originaux restent inchangés. Le costume ivoire de Seika provient d’une illustration frontale explicitement publiée dans sa biographie, pas du chargement de son avatar inaccessible.

Pour reproduire les compositions : installer Node.js et sharp, puis exécuter node public/destins-art/render-compositions.cjs depuis le projet. Les packs narratifs publiés ne sont pas modifiés par cette opération.
