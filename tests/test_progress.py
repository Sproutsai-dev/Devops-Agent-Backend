"""What the console can read while a question is being planned."""
import asyncio

from app.decide import progress


def test_notes_are_read_from_where_the_reader_left_off():
    progress.begin("chat-p1", "turn-1")
    progress.doing("Reading the question", 10)
    progress.doing("Writing the plan", 40)
    first = progress.read("chat-p1", 0)
    notes = first["notes"]
    assert [note["text"] for note in notes] == ["Reading the question", "Writing the plan"]
    assert progress.read("chat-p1", notes[-1]["seq"])["notes"] == []


def test_two_chats_at_once_do_not_mix():
    async def one(chat):
        progress.begin(chat, f"{chat}-key")
        for _ in range(3):
            progress.doing(chat, 10)
            await asyncio.sleep(0)

    async def both():
        await asyncio.gather(one("chat-p2"), one("chat-p3"))

    asyncio.run(both())
    for chat in ("chat-p2", "chat-p3"):
        assert {note["text"] for note in progress.read(chat, 0)["notes"]} == {chat}


def test_nothing_is_kept_for_an_unknown_chat():
    assert progress.read("chat-nobody", 0)["notes"] == []
