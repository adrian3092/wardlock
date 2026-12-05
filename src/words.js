// Words for suggested passphrases: common, easy to spell, easy to say.
// A suggestion is 6 words chosen uniformly at random (see suggestPassphrase in
// core.js); with ~250 words that is about 47 bits, and every guess against a
// stolen key file also costs an attacker a 256 MiB scrypt computation.
export const WORDS = `
animal apple arrow autumn badge baker bamboo banana barrel basket beach beaver
bedroom bicycle biscuit blanket blossom bottle bracket branch bread bridge bright broom
bubble bucket butter button cabin cactus camera candle canyon carpet carrot castle
cattle celery cherry chimney circle cliff clock cloud clover cobalt coffee comet
copper cotton cousin coyote crayon cricket crystal cupboard dancer desert diamond dinner
doctor dolphin donkey dragon drawer dream eagle earth echo elbow engine falcon
farmer feather fence fiddle finger forest fossil fountain garden garlic giant ginger
glacier globe goose grape gravel guitar hammer harbor harvest helmet hermit hiking
hollow honey horizon hotel island ivory jacket jaguar jelly jungle kettle kitten
ladder lantern lemon letter lilac lizard lobster magnet mango maple marble meadow
melon mirror mitten monkey moose mosaic mountain muffin museum napkin needle nectar
noodle number oasis ocean olive onion orange orchid otter oyster paddle palace
panda paper parrot pasta peach peanut pebble pencil pepper piano pickle pigeon
pillow pirate planet pocket potato pumpkin puzzle quarry rabbit radio rainbow raven
ribbon river robot rocket saddle salmon sandal sapphire saucer school scooter season
shadow shelter shovel signal silver skate sketch spider spinach sponge spoon squirrel
stable stamp station statue stone sugar summer sunset tablet teapot temple tennis
thunder ticket tiger timber toast tomato tractor trumpet tulip tunnel turtle umbrella
valley velvet violin volcano wagon walnut walrus window winter wizard wolf yogurt
zebra acorn anchor attic avocado balloon bandit beetle blender boulder bramble buckle
`
  .trim()
  .split(/\s+/);
