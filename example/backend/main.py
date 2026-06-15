import uvicorn
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from uuid import UUID, uuid4
from typing import Optional


app = FastAPI(title="Demo Server for SentryGate")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
    allow_credentials=False,
)


# --------------------------------------------------------------------------- #
#  Schemas                                                                     #
# --------------------------------------------------------------------------- #

class UserCreate(BaseModel):
    firstName: str = Field(..., max_length=255)
    lastName:  str = Field(..., max_length=255)
    email:     str = Field(..., max_length=255)


class UserUpdate(BaseModel):
    firstName: Optional[str] = Field(None, max_length=255)
    lastName:  Optional[str] = Field(None, max_length=255)
    email:     Optional[str] = Field(None, max_length=255)


class UserResponse(UserCreate):
    id: UUID


# --------------------------------------------------------------------------- #
#  In-memory store                                                             #
# --------------------------------------------------------------------------- #

user_db: dict[UUID, UserResponse] = {}


# --------------------------------------------------------------------------- #
#  Helpers                                                                     #
# --------------------------------------------------------------------------- #

def _get_or_404(user_id: UUID) -> UserResponse:
    user = user_db.get(user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    return user


# --------------------------------------------------------------------------- #
#  Routes                                                                      #
# --------------------------------------------------------------------------- #

@app.get("/")
def health():
    return {"message": "Server is running"}


@app.post("/v1/users", response_model=UserResponse, status_code=201)
def create_user(data: UserCreate):
    user = UserResponse(id=uuid4(), **data.model_dump())
    user_db[user.id] = user
    return user


@app.get("/v1/users", response_model=list[UserResponse])
def list_users():
    return list(user_db.values())


@app.get("/v1/users/{user_id}", response_model=UserResponse)
def get_user(user_id: UUID):
    return _get_or_404(user_id)


@app.put("/v1/users/{user_id}", response_model=UserResponse)
def update_user(user_id: UUID, data: UserUpdate):
    user = _get_or_404(user_id)
    updated = user.model_dump()
    for field, value in data.model_dump(exclude_unset=True).items():
        updated[field] = value
    user_db[user_id] = UserResponse(**updated)
    return user_db[user_id]


@app.delete("/v1/users/{user_id}", status_code=204)
def delete_user(user_id: UUID):
    _get_or_404(user_id)
    del user_db[user_id]


# --------------------------------------------------------------------------- #
#  Entry-point                                                                 #
# --------------------------------------------------------------------------- #

if __name__ == "__main__":
    uvicorn.run("main:app", host="localhost", port=8000, reload=True)