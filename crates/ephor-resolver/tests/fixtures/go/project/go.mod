module example.test/app

go 1.22

require (
	corp.example/private v1.0.0
	example.test/a v1.0.0
	example.test/b v1.1.0
	example.test/e v1.0.0
	example.test/f v1.0.0
)

require (
	example.test/Upper/Case v1.0.0 // indirect
	example.test/c v1.2.0 // indirect
	example.test/d v1.0.0 // indirect
	example.test/g v1.0.0 // indirect
)

replace example.test/e => ./local/e

replace example.test/f v1.0.0 => example.test/fork v1.0.1
