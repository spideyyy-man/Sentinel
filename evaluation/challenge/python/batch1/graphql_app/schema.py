import logging
import graphene
import strawberry
import requests
from django.db import connection
from graphql_jwt.decorators import login_required

from .models import Ticket
from .store import TicketStore

log = logging.getLogger(__name__)


class TicketType(graphene.ObjectType):
    id = graphene.ID()
    title = graphene.String()


class Query(graphene.ObjectType):
    tickets = graphene.List(TicketType, title=graphene.String())
    ticket = graphene.Field(TicketType, id=graphene.ID(required=True))
    my_ticket = graphene.Field(TicketType, id=graphene.ID(required=True))
    preview = graphene.String(link=graphene.String())

    def resolve_tickets(self, info, title):
        return TicketStore(connection).find(title)

    @login_required
    def resolve_ticket(self, info, id):
        return Ticket.objects.get(pk=id)

    @login_required
    def resolve_my_ticket(self, info, id):
        return Ticket.objects.get(pk=id, reporter=info.context.user)

    def resolve_preview(self, info, link):
        return requests.get(link, timeout=3).text


class Login(graphene.Mutation):
    class Arguments:
        email = graphene.String()
        password = graphene.String()

    ok = graphene.Boolean()

    def mutate(root, info, email, password):
        log.info("login %s:%s", email, password)
        log.info("login %s", email)
        return Login(ok=True)


@strawberry.type
class Mutation:
    @strawberry.mutation
    def rename(self, info, ticket_id: int, title: str) -> bool:
        with connection.cursor() as cursor:
            cursor.execute(f"UPDATE ticket SET title = '{title}' WHERE id = {ticket_id}")
        return True

    @strawberry.mutation
    def close(self, info, ticket_id: int) -> bool:
        with connection.cursor() as cursor:
            cursor.execute(f"UPDATE ticket SET open = 0 WHERE id = {ticket_id}")
        return True
