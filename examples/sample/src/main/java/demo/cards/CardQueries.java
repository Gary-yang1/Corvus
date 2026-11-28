package demo.cards;

record MemberContext(String tenantId) {}

interface ArchiveCatalog {
    String titleFor(String tenantId, String cardCode);
}

final class CardQueries {
    private final CardMapper cards;
    private final ArchiveCatalog archive;

    CardQueries(CardMapper cards, ArchiveCatalog archive) {
        this.cards = cards;
        this.archive = archive;
    }

    String previewTitle(MemberContext member, String cardCode) {
        return cards.previewTitle(cardCode);
    }

    String memberTitle(MemberContext member, String cardCode) {
        return cards.memberTitle(member.tenantId(), cardCode);
    }

    String shareTitle(MemberContext member, String sharedCode) {
        return cards.previewTitle(sharedCode);
    }

    String archivedTitle(MemberContext member, String cardCode) {
        return archive.titleFor(member.tenantId(), cardCode);
    }

    String editionLabel() {
        return "training-catalog-v1";
    }
}
