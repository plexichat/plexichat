"""
Interaction handler - Process and respond to interactions.
"""

import time
import json
from typing import Optional, Dict, Any

import utils.logger as logger
from src.core.events.snowflakes import stringify_snowflake_ids
from src.utils.encryption import generate_snowflake_id, encrypt_data, decrypt_data

from ..models import (
    Interaction,
    InteractionData,
    InteractionResponse,
    InteractionType,
    InteractionResponseType,
    ComponentType,
    CommandType,
)
from ..exceptions import (
    InteractionNotFoundError,
    InteractionExpiredError,
    InteractionAlreadyRespondedError,
    InteractionValidationError,
)
from ..oauth.tokens import (
    generate_interaction_token,
    verify_token_hash,
    parse_oauth_token,
)
from .components import validate_components


INTERACTION_TOKEN_EXPIRY = 900

# SECURITY: ``data`` is attacker-influenced (command options, resolved bodies,
# custom ids, ...) and is forwarded verbatim to ``json.dumps`` -> ``encrypt_data``
# -> the ``app_interactions`` row and then dispatched to bots.  Without ceilings
# a single crafted payload can force an unbounded allocation during
# serialization/encryption and persist/dispatch an arbitrarily large blob.  The
# bounds below fail closed at the core boundary; they match the callback-side
# ceilings used for interaction responses.
MAX_INTERACTION_DATA_LENGTH = 64 * 1024
MAX_INTERACTION_OPTIONS = 25
MAX_INTERACTION_OPTION_VALUE_LENGTH = 6000
MAX_INTERACTION_NESTING_DEPTH = 12
MAX_INTERACTION_NODE_COUNT = 2048
MAX_INTERACTION_LIST_LENGTH = 256
MAX_INTERACTION_STRING_LENGTH = 8192


def _validate_interaction_data(data: Any) -> str:
    """Fail closed on malformed or oversized interaction data.

    Runs *before* any serialization/allocation so a hostile payload cannot
    exhaust memory/CPU through a huge flat list, deep nesting or long strings.
    Raises :class:`InteractionValidationError` on the first violation.

    Returns the single canonical ``json.dumps(data)`` string used for the size
    gate so the caller can encrypt/persist that exact string without paying for
    a second full serialization of the same payload.
    """
    if not isinstance(data, dict):
        raise InteractionValidationError(
            "Invalid interaction data", ["data must be an object"]
        )

    nodes = 0
    stack: list[tuple[Any, int]] = [(data, 0)]
    while stack:
        node, depth = stack.pop()
        nodes += 1
        if nodes > MAX_INTERACTION_NODE_COUNT:
            raise InteractionValidationError(
                "Interaction data exceeds the node limit",
                [f"more than {MAX_INTERACTION_NODE_COUNT} nodes"],
            )
        if depth > MAX_INTERACTION_NESTING_DEPTH:
            raise InteractionValidationError(
                "Interaction data is nested too deeply",
                [f"depth exceeds {MAX_INTERACTION_NESTING_DEPTH}"],
            )
        if isinstance(node, dict):
            for key, value in node.items():
                if not isinstance(key, str) or len(key) > MAX_INTERACTION_STRING_LENGTH:
                    raise InteractionValidationError(
                        "Invalid interaction data key",
                        ["key is too long or non-string"],
                    )
                stack.append((value, depth + 1))
        elif isinstance(node, list):
            if len(node) > MAX_INTERACTION_LIST_LENGTH:
                raise InteractionValidationError(
                    "Interaction data list is too large",
                    [f"more than {MAX_INTERACTION_LIST_LENGTH} entries"],
                )
            for item in node:
                stack.append((item, depth + 1))
        elif isinstance(node, str):
            if len(node) > MAX_INTERACTION_STRING_LENGTH:
                raise InteractionValidationError(
                    "Interaction data string is too long",
                    [f"string exceeds {MAX_INTERACTION_STRING_LENGTH} characters"],
                )

    options = data.get("options")
    if options is not None:
        if not isinstance(options, list):
            raise InteractionValidationError(
                "Invalid interaction options", ["options must be a list"]
            )
        if len(options) > MAX_INTERACTION_OPTIONS:
            raise InteractionValidationError(
                "Too many interaction options",
                [f"more than {MAX_INTERACTION_OPTIONS} options"],
            )
        for option in options:
            if not isinstance(option, dict):
                raise InteractionValidationError(
                    "Invalid interaction option", ["option must be an object"]
                )
            value = option.get("value")
            if (
                isinstance(value, str)
                and len(value) > MAX_INTERACTION_OPTION_VALUE_LENGTH
            ):
                raise InteractionValidationError(
                    "Interaction option value is too long",
                    [
                        f"option value exceeds {MAX_INTERACTION_OPTION_VALUE_LENGTH} characters"
                    ],
                )
            nested = option.get("options")
            if nested is not None and not isinstance(nested, list):
                raise InteractionValidationError(
                    "Invalid nested interaction options", ["options must be a list"]
                )

    try:
        # SECURITY: measure the exact string that create_interaction persists
        # (``json.dumps(data)`` with its default, space-padded separators), not
        # a compact variant.  Using compact separators here would let a payload
        # whose compact form is just under the cap serialize well over it once
        # the space-padded form is actually stored/encrypted.
        serialized = json.dumps(data)
    except (TypeError, ValueError, RecursionError) as exc:
        raise InteractionValidationError(
            "Interaction data is not serializable", [str(exc)]
        ) from exc
    if len(serialized) > MAX_INTERACTION_DATA_LENGTH:
        raise InteractionValidationError(
            "Interaction data exceeds the allowed size",
            [f"data exceeds {MAX_INTERACTION_DATA_LENGTH} bytes"],
        )
    return serialized


def _require_interaction_issuer_active(db: Any, user_id: Any) -> None:
    """Deny a callback whose interaction issuer is missing, locked or deleted.

    An ``int.<id>.<secret>`` interaction token is a bearer credential minted
    for the user who triggered the interaction and handed to the bot through
    INTERACTION_CREATE. The callback route is anonymous: the token in the URL
    is the sole credential. Resolving it checked the token hash and expiry but
    never re-read the issuer's LIVE account state. The admin status-toggle
    writes ``account_locked = 1`` and the deletion freeze writes
    ``deletion_status = 'frozen'`` straight into ``auth_users`` without
    touching ``app_interactions``, so a token minted while the issuer was
    active kept letting a bot respond on every worker for its whole TTL.
    Re-run the issuer-state gate at resolve time and fail closed to the static
    not-found error on any denial or lookup fault, mirroring the invite,
    webhook, OAuth-code and share-link issuer gates.
    """
    try:
        uid = int(user_id)
    except (TypeError, ValueError):
        raise InteractionNotFoundError("Invalid interaction issuer")
    try:
        owner = db.fetch_one(
            "SELECT account_locked, deletion_status FROM auth_users WHERE id = ?",
            (uid,),
        )
    except Exception as exc:
        raise InteractionNotFoundError("Invalid interaction issuer") from exc
    if not owner:
        raise InteractionNotFoundError("Invalid interaction issuer")
    if hasattr(owner, "get"):
        locked = owner.get("account_locked")
        status = owner.get("deletion_status")
    else:
        locked = owner[0] if len(owner) > 0 else None
        status = owner[1] if len(owner) > 1 else None
    if bool(locked):
        raise InteractionNotFoundError("Invalid interaction issuer")
    if str(status or "active").lower() not in ("active", "none", ""):
        raise InteractionNotFoundError("Invalid interaction issuer")


class InteractionHandler:
    """Handles interaction processing and responses."""

    def __init__(self, db, config: Dict[str, Any], events_module=None):
        """
        Initialize interaction handler.

        Args:
            db: Database instance
            config: Interaction configuration
            events_module: Events module for dispatching
        """
        self._db = db
        self._config = config
        self._events = events_module

    def _current_time(self) -> int:
        """Get current Unix timestamp."""
        return int(time.time() * 1000)

    def create_interaction(
        self,
        application_id: int,
        interaction_type: InteractionType,
        user_id: int,
        data: Optional[Dict[str, Any]] = None,
        server_id: Optional[int] = None,
        channel_id: Optional[int] = None,
        message_id: Optional[int] = None,
        locale: Optional[str] = None,
        server_locale: Optional[str] = None,
    ) -> Interaction:
        """
        Create a new interaction.

        Args:
            application_id: Application ID
            interaction_type: Type of interaction
            user_id: User who triggered interaction
            data: Interaction data
            server_id: Server ID
            channel_id: Channel ID
            message_id: Message ID (for component interactions)
            locale: User locale
            server_locale: Server locale

        Returns:
            Interaction with token
        """
        interaction_id = generate_snowflake_id()
        now = self._current_time()

        full_token, token_hash = generate_interaction_token(interaction_id)

        if data:
            # SECURITY: validate/bound the attacker-influenced payload and reuse
            # the one serialization it produces for encryption/persistence.
            plaintext = _validate_interaction_data(data)
            try:
                data_json = encrypt_data(
                    plaintext, context=f"interaction:{interaction_id}"
                )
            except Exception as e:
                # SECURITY: fail closed.  Storing plaintext when encryption
                # breaks would silently downgrade the confidentiality of every
                # interaction payload until the operator notices.  Surface the
                # failure so the caller can retry with a working crypto backend.
                logger.error(f"Encryption of interaction data failed: {e}")
                raise InteractionValidationError(
                    "Failed to encrypt interaction data",
                    ["Encryption subsystem unavailable"],
                ) from e
        else:
            data_json = None

        self._db.execute(
            """INSERT INTO app_interactions
               (id, application_id, interaction_type, data, server_id, channel_id,
                user_id, token_hash, version, message_id, locale, server_locale, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                interaction_id,
                application_id,
                interaction_type.value,
                data_json,
                server_id,
                channel_id,
                user_id,
                token_hash,
                1,
                message_id,
                locale,
                server_locale,
                now,
            ),
        )

        interaction_data = None
        if data:
            interaction_data = self._parse_interaction_data(data)

        logger.debug(f"Interaction created: {interaction_id} for app {application_id}")

        return Interaction(
            id=interaction_id,
            application_id=application_id,
            interaction_type=interaction_type,
            data=interaction_data,
            server_id=server_id,
            channel_id=channel_id,
            user_id=user_id,
            token=full_token,
            version=1,
            message_id=message_id,
            locale=locale,
            server_locale=server_locale,
            created_at=now,
            token_hash=token_hash,
        )

    def get_interaction(self, interaction_id: int) -> Optional[Interaction]:
        """
        Get an interaction by ID.

        Args:
            interaction_id: Interaction ID

        Returns:
            Interaction or None
        """
        row = self._db.fetch_one(
            """SELECT id, application_id, interaction_type, data, server_id,
                      channel_id, user_id, token_hash, version, message_id,
                      locale, server_locale, created_at, responded,
                      response_payload_encrypted
               FROM app_interactions WHERE id = ?""",
            (interaction_id,),
        )

        if not row:
            return None

        return self._row_to_interaction(row)

    def verify_interaction_token(self, token: str) -> Interaction:
        """
        Verify an interaction token and return the interaction.

        Args:
            token: Interaction token

        Returns:
            Interaction

        Raises:
            InteractionNotFoundError: Interaction not found
            InteractionExpiredError: Token expired
        """
        parsed = parse_oauth_token(token)
        if not parsed or parsed["token_type"] != "int":
            raise InteractionNotFoundError("Invalid interaction token")

        interaction = self.get_interaction(parsed["id"])
        if not interaction:
            raise InteractionNotFoundError("Interaction not found")

        if not interaction.token_hash or not verify_token_hash(
            parsed["secret"], interaction.token_hash
        ):
            raise InteractionNotFoundError("Invalid interaction token")

        expiry = self._config.get("interaction_timeout", INTERACTION_TOKEN_EXPIRY)
        if self._current_time() > interaction.created_at + expiry * 1000:
            raise InteractionExpiredError("Interaction token has expired")

        # The token's own gates above are not an authorization decision on
        # their own: re-check the issuer's LIVE account state at resolve time
        # and fail closed on a locked / frozen / missing issuer or a state
        # lookup fault. All callback consumers share this resolver.
        _require_interaction_issuer_active(self._db, interaction.user_id)

        return interaction

    def respond(
        self,
        interaction_token: str,
        response: InteractionResponse,
        application_id: Optional[int] = None,
    ) -> bool:
        """
        Respond to an interaction.

        Args:
            interaction_token: Interaction token
            response: Response to send

        Returns:
            True if response sent

        Raises:
            InteractionNotFoundError: Interaction not found
            InteractionExpiredError: Token expired
            InteractionAlreadyRespondedError: Already responded
            InteractionValidationError: Invalid response
        """
        interaction = self.verify_interaction_token(interaction_token)

        if application_id is not None and interaction.application_id != application_id:
            raise InteractionNotFoundError(
                "Interaction does not belong to this application"
            )

        if interaction.responded:
            raise InteractionAlreadyRespondedError(
                "Interaction has already been responded to"
            )

        issues = self._validate_response(interaction, response)
        if issues:
            raise InteractionValidationError("Invalid response", issues)

        response_payload = json.dumps(
            {
                "response_type": int(response.response_type),
                "content": response.content,
                "embeds": response.embeds or [],
                "components": response.components or [],
                "flags": response.flags,
                "tts": response.tts,
                "allowed_mentions": response.allowed_mentions,
                "attachments": response.attachments or [],
                "choices": response.choices or [],
                "custom_id": response.custom_id,
                "title": response.title,
            },
            separators=(",", ":"),
        )
        response_encrypted = encrypt_data(
            response_payload, context=f"interaction-response:{interaction.id}"
        )
        # Atomic responded guard prevents two concurrent callbacks from both
        # becoming the stored original response.
        result = self._db.execute(
            """UPDATE app_interactions
               SET responded = 1, response_payload_encrypted = ?
               WHERE id = ? AND responded = 0""",
            (response_encrypted, interaction.id),
        )
        if hasattr(result, "rowcount") and result.rowcount == 0:
            raise InteractionAlreadyRespondedError(
                "Interaction has already been responded to"
            )

        logger.debug(
            f"Interaction {interaction.id} responded with type {response.response_type}"
        )

        return True

    def create_followup(
        self,
        interaction_token: str,
        content: Optional[str] = None,
        embeds: Optional[list] = None,
        components: Optional[list] = None,
        ephemeral: bool = False,
    ) -> Dict[str, Any]:
        """
        Create a followup message for an interaction.

        Args:
            interaction_token: Interaction token
            content: Message content
            embeds: Message embeds
            components: Message components
            ephemeral: Whether message is ephemeral

        Returns:
            Followup message data
        """
        interaction = self.verify_interaction_token(interaction_token)

        message_id = generate_snowflake_id()

        return {
            "id": str(message_id),
            "interaction_id": str(interaction.id),
            "content": content,
            "embeds": embeds or [],
            "components": components or [],
            "flags": 64 if ephemeral else 0,
        }

    def edit_original(
        self,
        interaction_token: str,
        content: Optional[str] = None,
        embeds: Optional[list] = None,
        components: Optional[list] = None,
    ) -> Dict[str, Any]:
        """
        Edit the original interaction response.

        Args:
            interaction_token: Interaction token
            content: New content
            embeds: New embeds
            components: New components

        Returns:
            Updated message data
        """
        interaction = self.verify_interaction_token(interaction_token)

        if not interaction.response:
            raise InteractionNotFoundError("Interaction response not found")
        updated = dict(interaction.response)
        if content is not None:
            updated["content"] = content
        if embeds is not None:
            updated["embeds"] = embeds
        if components is not None:
            updated["components"] = components
        encrypted = encrypt_data(
            json.dumps(updated, separators=(",", ":")),
            context=f"interaction-response:{interaction.id}",
        )
        self._db.execute(
            "UPDATE app_interactions SET response_payload_encrypted = ? WHERE id = ? AND responded = 1",
            (encrypted, interaction.id),
        )
        return {"interaction_id": str(interaction.id), **updated}

    def delete_original(self, interaction_token: str) -> bool:
        """
        Delete the original interaction response.

        Args:
            interaction_token: Interaction token

        Returns:
            True if deleted
        """
        interaction = self.verify_interaction_token(interaction_token)
        if not interaction.response:
            raise InteractionNotFoundError("Interaction response not found")
        self._db.execute(
            "UPDATE app_interactions SET response_payload_encrypted = NULL, responded = 0 WHERE id = ?",
            (interaction.id,),
        )
        return True

    def dispatch_interaction(self, interaction: Interaction) -> None:
        """
        Dispatch an interaction event to the gateway.

        Args:
            interaction: Interaction to dispatch
        """
        if not self._events:
            return

        from src.core.events.models import Event
        from src.core.events.types import EventType

        event_data = {
            "id": str(interaction.id),
            "application_id": str(interaction.application_id),
            "type": interaction.interaction_type.value,
            "token": interaction.token,
            "version": interaction.version,
        }

        if interaction.data:
            event_data["data"] = self._interaction_data_to_dict(interaction.data)

        if interaction.server_id:
            event_data["guild_id"] = str(interaction.server_id)

        if interaction.channel_id:
            event_data["channel_id"] = str(interaction.channel_id)

        event_data["user"] = {"id": str(interaction.user_id)}

        if interaction.message_id:
            event_data["message"] = {"id": str(interaction.message_id)}

        if interaction.locale:
            event_data["locale"] = interaction.locale

        if interaction.server_locale:
            event_data["guild_locale"] = interaction.server_locale

        logger.debug(f"Dispatching INTERACTION_CREATE for {interaction.id}")

        bot_id = None
        row = self._db.fetch_one(
            "SELECT bot_id FROM app_applications WHERE id = ?",
            (interaction.application_id,),
        )
        if row and row["bot_id"]:
            bot_id = row["bot_id"]

        event = Event(
            event_type=EventType.INTERACTION_CREATE,
            # The interaction body nests ids a bot reads directly (``data.id``,
            # ``data.target_id``, ``resolved`` users/members/channels/roles,
            # option values). Stringify the whole payload at the emitter so the
            # bot never receives a rounded 64-bit id even on a delivery path
            # that bypasses the websocket dispatcher backstop.
            data=stringify_snowflake_ids(event_data),
            server_id=interaction.server_id,
            channel_id=interaction.channel_id,
            user_id=interaction.user_id,
        )

        if bot_id:
            self._events.dispatch(event, user_ids=[bot_id])
        else:
            # Fail closed: an unresolved bot-owner audience must NEVER be
            # handed to events.dispatch as ``None``. The EventRouter treats
            # ``None`` as "route by scope", and this server-scoped
            # INTERACTION_CREATE carries the private interaction token and
            # body -- widening it would deliver that content to every member
            # of the server, including non-participants. No verifiable
            # recipient means no recipients.
            self._events.dispatch(event, user_ids=[])

    def _validate_response(
        self,
        interaction: Interaction,
        response: InteractionResponse,
    ) -> list:
        """Validate a response for an interaction."""
        issues = []

        if interaction.interaction_type == InteractionType.PING:
            if response.response_type != InteractionResponseType.PONG:
                issues.append("Ping interactions must respond with PONG")

        elif (
            interaction.interaction_type
            == InteractionType.APPLICATION_COMMAND_AUTOCOMPLETE
        ):
            if (
                response.response_type
                != InteractionResponseType.APPLICATION_COMMAND_AUTOCOMPLETE_RESULT
            ):
                issues.append(
                    "Autocomplete interactions must respond with autocomplete results"
                )
            elif not response.choices:
                pass
            elif len(response.choices) > 25:
                issues.append("Autocomplete response exceeds 25 choices")

        elif interaction.interaction_type == InteractionType.MODAL_SUBMIT:
            if response.response_type == InteractionResponseType.MODAL:
                issues.append("Cannot respond to modal submit with another modal")

        elif interaction.interaction_type == InteractionType.MESSAGE_COMPONENT:
            if response.response_type in (
                InteractionResponseType.PONG,
                InteractionResponseType.MODAL,
                InteractionResponseType.APPLICATION_COMMAND_AUTOCOMPLETE_RESULT,
            ):
                issues.append(
                    f"Cannot respond to message component with {response.response_type.name}"
                )

        if response.components:
            if response.response_type == InteractionResponseType.MODAL:
                valid, comp_issues = validate_components(response.components, "modal")
            else:
                valid, comp_issues = validate_components(response.components, "message")
            issues.extend(comp_issues)

        return issues

    def _parse_interaction_data(self, data: Dict[str, Any]) -> InteractionData:
        """Parse interaction data from dict."""
        command_type = data.get("type")
        if command_type is not None:
            command_type = (
                CommandType(command_type)
                if isinstance(command_type, int)
                else command_type
            )

        component_type = data.get("component_type")
        if component_type is not None:
            component_type = (
                ComponentType(component_type)
                if isinstance(component_type, int)
                else component_type
            )

        return InteractionData(
            id=data.get("id", 0),
            name=data.get("name", ""),
            command_type=command_type,
            resolved=data.get("resolved"),
            options=data.get("options"),
            custom_id=data.get("custom_id"),
            component_type=component_type,
            values=data.get("values"),
            target_id=data.get("target_id"),
            components=data.get("components"),
        )

    def _interaction_data_to_dict(self, data: InteractionData) -> Dict[str, Any]:
        """Convert interaction data to dict."""
        result = {}

        if data.id:
            result["id"] = str(data.id)
        if data.name:
            result["name"] = data.name
        if data.command_type:
            result["type"] = (
                data.command_type.value
                if isinstance(data.command_type, CommandType)
                else data.command_type
            )
        if data.resolved:
            result["resolved"] = data.resolved
        if data.options:
            result["options"] = data.options
        if data.custom_id:
            result["custom_id"] = data.custom_id
        if data.component_type:
            result["component_type"] = (
                data.component_type.value
                if isinstance(data.component_type, ComponentType)
                else data.component_type
            )
        if data.values:
            result["values"] = data.values
        if data.target_id:
            result["target_id"] = str(data.target_id)
        if data.components:
            result["components"] = data.components

        return result

    def _row_to_interaction(self, row) -> Interaction:
        """Convert database row to Interaction."""
        data = None
        raw_data = row["data"]
        if raw_data:
            decoded: Any = None
            try:
                # decrypt_data returns the decrypted plaintext (a JSON
                # string), so parse it into a dict before passing it to
                # _parse_interaction_data which expects a mapping.
                plaintext = decrypt_data(raw_data, context=f"interaction:{row['id']}")
                decoded = json.loads(plaintext)
            except Exception:
                try:
                    decoded = json.loads(raw_data)
                except (json.JSONDecodeError, TypeError):
                    decoded = None
            if decoded is not None and isinstance(decoded, dict):
                data = self._parse_interaction_data(decoded)

        response = None
        encrypted_response = row.get("response_payload_encrypted")
        if encrypted_response:
            try:
                response = json.loads(
                    decrypt_data(
                        encrypted_response,
                        context=f"interaction-response:{row['id']}",
                    )
                )
            except Exception:
                response = None

        return Interaction(
            id=row["id"],
            application_id=row["application_id"],
            interaction_type=InteractionType(row["interaction_type"]),
            data=data,
            server_id=row["server_id"],
            channel_id=row["channel_id"],
            user_id=row["user_id"],
            token="",
            version=row["version"],
            message_id=row["message_id"],
            locale=row["locale"],
            server_locale=row["server_locale"],
            created_at=row["created_at"],
            responded=bool(row["responded"]),
            response=response,
            token_hash=row["token_hash"],
        )
